package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.sitemap.SiteMap;
import java.time.Duration;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ScheduledExecutorService;
import java.util.function.BiConsumer;
import java.util.function.BiPredicate;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;

/**
 * Whether Burp has traffic for a host of the table, as a flag that is worked out and never stored or exported. It starts
 * as unknown. Hosts with leaks are looked up in the site map, one host per task on the Burp thread with a pause between
 * tasks, and from then on the traffic watcher marks a host when a request for it passes. Nothing is sent to any host.
 */
public final class HostTraffic {

    /** The wait between two lookups, so Burp's site map is walked at a gentle pace. */
    static final Duration PAUSE = Duration.ofSeconds(1);
    /** The wait after a walk longer than {@link #SLOW_WALK}: a large site map. */
    static final Duration SLOW_PAUSE = Duration.ofSeconds(10);
    static final Duration SLOW_WALK = Duration.ofMillis(300);

    private final BiPredicate<String, BooleanSupplier> lookup;
    private final Predicate<String> hasRow;
    private final BiConsumer<Runnable, Duration> later;
    private final Runnable changed;
    private final LongSupplier nanoTime;
    private final RepeatedFailure redrawFailure;
    /** Hosts with traffic, and hosts the site map had nothing for. Only hosts with a row get in, so both are bounded. */
    private final Set<String> yes = ConcurrentHashMap.newKeySet();
    private final Set<String> no = ConcurrentHashMap.newKeySet();
    /** Guarded by this: hosts waiting for a lookup, and whether a lookup task is on its way. */
    private final Set<String> pending = new LinkedHashSet<>();
    private boolean scheduled;
    private volatile boolean closed;
    private volatile Duration pause = PAUSE;

    /** Lookups wait on the shared {@code timer}, which hands each one to {@code burpThread}. */
    public HostTraffic(MontoyaApi api, Predicate<String> hasRow, Executor burpThread, ScheduledExecutorService timer,
            Runnable changed, Consumer<String> lines, BiConsumer<String, Throwable> failures) {
        this((host, stop) -> inSiteMap(api.siteMap(), host, stop), hasRow,
                (task, delay) -> SharedTimer.later(timer, () -> burpThread.execute(task), delay), changed, lines, failures,
                System::nanoTime);
    }

    /**
     * {@code lookup} asks the site map whether the host has an item with a response, and stops early when told to, {@code hasRow} whether it has a row
     * (lock-free), {@code later} runs a task on the Burp thread after a delay and {@code changed} hears a new flag. A
     * {@code changed} that keeps failing goes to {@code failures} once, then to {@code lines} now and then.
     */
    HostTraffic(BiPredicate<String, BooleanSupplier> lookup, Predicate<String> hasRow, BiConsumer<Runnable, Duration> later, Runnable changed,
            Consumer<String> lines, BiConsumer<String, Throwable> failures, LongSupplier nanoTime) {
        this.lookup = lookup;
        this.hasRow = hasRow;
        this.later = later;
        this.changed = changed;
        this.nanoTime = nanoTime;
        this.redrawFailure = new RepeatedFailure("Hirdman Radar: the Traffic column could not be redrawn",
                "Hirdman Radar: the Traffic column is redrawn again", lines, failures, nanoTime);
    }

    /** True when Burp has traffic for the host, false when the site map had none, null while it is not known. */
    public @Nullable Boolean traffic(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        if (yes.contains(h)) {
            return Boolean.TRUE;
        }
        return no.contains(h) ? Boolean.FALSE : null;
    }

    /** A request for the host passed Burp: on any thread, without a lock; only hosts with a row are kept. */
    public void seen(String host) {
        if (closed || host == null) {
            return;
        }
        String h = host.toLowerCase(Locale.ROOT);
        if (!yes.contains(h) && hasRow.test(h) && yes.add(h)) {
            no.remove(h);
            changed.run();
        }
    }

    /** Hosts to look up in the site map: each one once, a host that traffic already marked is skipped. */
    public void lookUp(Collection<String> hosts) {
        synchronized (this) {
            if (closed) {
                return;
            }
            for (String host : hosts) {
                String h = host.toLowerCase(Locale.ROOT);
                if (!yes.contains(h) && !no.contains(h)) {
                    pending.add(h);
                }
            }
            if (pending.isEmpty() || scheduled) {
                return;
            }
            scheduled = true;
        }
        later.accept(this::step, pause);
    }

    /** The rows that have leaks, for the first pass after the saved results are in. */
    public void lookUpRows(Collection<HostResult> rows) {
        lookUp(rows.stream().filter(HostResult::hasLeaks).map(HostResult::host).toList());
    }

    /** Extension unload: no more lookups, no more flags. */
    public void close() {
        closed = true;
        synchronized (this) {
            pending.clear();
        }
        yes.clear();
        no.clear();
    }

    private void step() {
        String host = null;
        synchronized (this) {
            while (host == null && !pending.isEmpty() && !closed) {
                String next = pending.iterator().next();
                pending.remove(next);
                if (!yes.contains(next) && !no.contains(next)) {
                    host = next;
                }
            }
            if (host == null) {
                scheduled = false;
                return;
            }
        }
        boolean found = false;
        boolean asked = false;
        try {
            long start = nanoTime.getAsLong();
            found = lookup.test(host, () -> closed);
            asked = true;
            pause = nanoTime.getAsLong() - start > SLOW_WALK.toNanos() ? SLOW_PAUSE : PAUSE;
        } finally {
            // A failed lookup leaves the host unknown, and the next hosts are still looked up; the Burp thread logs the failure.
            if (asked && !closed) {
                if (found) {
                    yes.add(host);
                } else if (!yes.contains(host)) {
                    no.add(host);
                }
                try {
                    changed.run();
                    redrawFailure.worked();
                } catch (RuntimeException e) {
                    // Only a redraw request: it must not hide the lookup's own failure or stop the next hosts.
                    redrawFailure.failed(e);
                }
            }
            boolean more;
            synchronized (this) {
                more = !pending.isEmpty() && !closed;
                scheduled = more;
            }
            if (more) {
                later.accept(this::step, pause);
            }
        }
    }

    /**
     * Whether the host has an item with a response. The filter reads only the URL, and loads an item only for the host's own
     * items until one has a response; it returns false, so Burp builds no list.
     */
    // The filter collects the answer itself, so the returned list is empty.
    @SuppressWarnings("ReturnValueIgnored")
    static boolean inSiteMap(SiteMap siteMap, String host, BooleanSupplier stop) {
        boolean[] hit = {false};
        siteMap.requestResponses(node -> {
            if (hit[0] || stop.getAsBoolean()) {
                return false;
            }
            try {
                if (onHost(node.url(), host) && node.requestResponse().hasResponse()) {
                    hit[0] = true;
                }
            } catch (RuntimeException e) {
                // One item that cannot be read must not end the walk.
            }
            return false;
        });
        return hit[0];
    }

    private static boolean onHost(String url, String host) {
        int end = BurpSiteMap.authorityEnd(url);
        return end > 0 && BurpSiteMap.host(url.substring(0, end).toLowerCase(Locale.ROOT)).equals(host);
    }
}
