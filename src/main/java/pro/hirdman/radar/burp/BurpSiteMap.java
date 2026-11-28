package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.sitemap.SiteMap;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.ScheduledExecutorService;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;

/**
 * Puts hosts into Target > Site map as entries without a response; checked High and Medium hosts carry the note and
 * colour of the Proxy history marks. Nothing is sent to the hosts. Burp overwrites a matching
 * item, so a host that already has anything in the site map is left alone. Found hosts go in only when in scope: a Scan
 * started on a site map branch would reach every host in it.
 */
public final class BurpSiteMap {

    /** Distinct first path segments per origin whose first URL is asked about scope. */
    static final int SAMPLES = 32;
    /** Found hosts wait this long for more: Burp locks its site map for a whole walk, so a scan walks it a few times only. */
    static final Duration GATHER = Duration.ofSeconds(30);
    /** A walk longer than {@link #SLOW_WALK} means a large site map: found hosts then wait this long, and a job's end. */
    static final Duration SLOW_GATHER = Duration.ofMinutes(5);
    static final Duration SLOW_WALK = Duration.ofMillis(300);

    private record Put(int added, int there) {
    }

    private final MontoyaApi api;
    private final Predicate<String> inScope;
    private final Function<String, HttpRequestResponse> entry;
    private final Function<String, Optional<HostResult>> rows;
    private final Marker marker;
    private final Function<Set<String>, Set<String>> presentAmong;
    private final Executor burpThread;
    private final BiConsumer<Runnable, Duration> later;
    private final LongSupplier nanoTime;
    private final Set<String> seen = new HashSet<>();
    private final Set<String> pending = new LinkedHashSet<>();
    /** Walks and adds take this lock, not {@code this}: hosts handed in meanwhile only wait for the set updates. */
    private final Object walkLock = new Object();
    private boolean drainQueued;
    /** Counts flushes: a gathering that was waiting when the job's end walked its hosts finds it changed and does nothing. */
    private long round;
    /** The last walk took longer than {@link #SLOW_WALK}. */
    private volatile boolean slow;
    private volatile boolean off;

    /** The entry with a note and a colour, as Burp's site map shows them. */
    @FunctionalInterface
    interface Marker {
        HttpRequestResponse mark(HttpRequestResponse entry, String note, HighlightColor color);
    }

    /**
     * Batches of found hosts wait on the shared {@code timer}, which hands them to {@code burpThread}. A host that is
     * checked with High or Medium risk goes in with the Proxy note and a colour.
     */
    public BurpSiteMap(MontoyaApi api, ResultStore store, Executor burpThread, ScheduledExecutorService timer) {
        this(api, url -> api.scope().isInScope(url), url -> HttpRequestResponse.httpRequestResponse(HttpRequest.httpRequestFromUrl(url), null),
                store::peek, (entry, note, color) -> entry.withAnnotations(Annotations.annotations(note, color)),
                roots -> walk(api, roots), burpThread,
                (task, delay) -> SharedTimer.later(timer, () -> burpThread.execute(task), delay), System::nanoTime);
    }

    /**
     * Burp's factories work only inside Burp, so tests pass their own. {@code later} runs a task on {@code burpThread}
     * after a delay; {@code nanoTime} times the walks.
     */
    BurpSiteMap(MontoyaApi api, Predicate<String> inScope, Function<String, HttpRequestResponse> entry,
            Function<String, Optional<HostResult>> rows, Marker marker, Function<Set<String>, Set<String>> presentAmong,
            Executor burpThread, BiConsumer<Runnable, Duration> later, LongSupplier nanoTime) {
        this.api = api;
        this.inScope = inScope;
        this.entry = entry;
        this.rows = rows;
        this.marker = marker;
        this.presentAmong = presentAmong;
        this.burpThread = burpThread;
        this.later = later;
        this.nanoTime = nanoTime;
    }

    /**
     * Hosts the plugin learned about, in batches on the Burp thread after {@link #GATHER}, or {@link #SLOW_GATHER} on a
     * large site map; each in-scope host is looked at once per session.
     */
    public void addFound(Collection<String> hosts) {
        long r;
        synchronized (this) {
            if (off) {
                return;
            }
            for (String host : hosts) {
                if (seen.add(host)) {
                    pending.add(host);
                }
            }
            if (pending.isEmpty() || drainQueued) {
                return;
            }
            drainQueued = true;
            r = round;
        }
        later.accept(() -> gathered(r), slow ? SLOW_GATHER : GATHER);
    }

    /** A job has ended: one walk now for every host gathered so far, instead of waiting out the gathering. */
    public void flush() {
        synchronized (this) {
            if (off || pending.isEmpty()) {
                return;
            }
            round++;
            drainQueued = false;
        }
        burpThread.execute(this::drain);
    }

    /** Extension unload: no automatic add walks the site map from here on; the row menu still can. */
    public void close() {
        off = true;
    }

    private void gathered(long r) {
        synchronized (this) {
            if (r != round) {
                return;
            }
            drainQueued = false;
        }
        drain();
    }

    private void drain() {
        List<String> batch;
        synchronized (this) {
            batch = new ArrayList<>(pending);
            pending.clear();
            if (off || batch.isEmpty()) {
                return;
            }
        }
        List<String> out = batch.stream().filter(h -> !inScope(h)).toList();
        if (!out.isEmpty()) {
            batch.removeAll(out);
            // Asked again when a later check finds them, so a scope change takes effect.
            synchronized (this) {
                out.forEach(seen::remove);
            }
        }
        if (!batch.isEmpty()) {
            put(batch);
        }
    }

    private boolean inScope(String host) {
        try {
            return inScope.test(IssuePlanner.baseUrl(host));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** The row menu: tries even when automatic adds are off, and returns the event log line. */
    public String addSelected(Collection<String> hosts) {
        synchronized (this) {
            seen.addAll(hosts);
        }
        Put p = put(List.copyOf(hosts));
        if (p == null) {
            return "Hirdman Radar: Burp did not take the site map entries, see the Errors tab of this extension";
        }
        String line = "Hirdman Radar: added " + StatusText.count(p.added(), "host") + " to the site map";
        return p.there() == 0 ? line
                : line + ", " + StatusText.count(p.there(), "host") + (p.there() == 1 ? " was" : " were") + " there already";
    }

    /** One site map walk for the whole batch; null when Burp refused, which turns automatic adds off. */
    private @Nullable Put put(List<String> hosts) {
        Map<String, String> roots = new LinkedHashMap<>();
        hosts.forEach(h -> roots.put(IssuePlanner.baseUrl(h), h));
        synchronized (walkLock) {
            try {
                long start = nanoTime.getAsLong();
                Set<String> there = presentAmong.apply(roots.keySet());
                slow = nanoTime.getAsLong() - start > SLOW_WALK.toNanos();
                int added = 0;
                for (Map.Entry<String, String> root : roots.entrySet()) {
                    if (!there.contains(root.getKey())) {
                        api.siteMap().add(marked(entry.apply(root.getKey()), root.getValue()));
                        added++;
                    }
                }
                return new Put(added, there.size());
            } catch (RuntimeException e) {
                off = true;
                api.logging().logToError("Hirdman Radar: Burp's site map did not take a host, so found hosts stay in the plugin tab only", e);
                return null;
            }
        }
    }

    /** A checked host with High or Medium risk carries the Proxy note and colour; every other host goes in plain. */
    private HttpRequestResponse marked(HttpRequestResponse item, String host) {
        Optional<HostResult> row = rows.apply(host);
        if (row.isEmpty() || (row.get().risk() != Risk.HIGH && row.get().risk() != Risk.MEDIUM)) {
            return item;
        }
        return marker.mark(item, ProxyHighlight.note(row.get()), ProxyHighlight.color(row.get().risk()));
    }

    /** Which of the roots have items. The filter only takes notes and returns false, so Burp builds no result list. */
    private static Set<String> walk(MontoyaApi api, Set<String> roots) {
        Set<String> hit = new HashSet<>();
        api.siteMap().requestResponses(node -> {
            String root = root(node.url());
            if (root != null && roots.contains(root)) {
                hit.add(root);
            }
            return false;
        });
        return hit;
    }

    /**
     * Hosts in Target > Site map with at least one in-scope item, in site map order. Burp holds its site map lock for the
     * whole walk, so the filter only notes strings (the first URL of each first path segment, up to SAMPLES per origin) and
     * loads no item; scope is asked after the walk. Call it off the EDT.
     */
    public static List<String> inScopeHosts(SiteMap siteMap, Predicate<String> inScope) {
        Map<String, List<String>> samples = new LinkedHashMap<>();
        Set<String> segments = new HashSet<>();
        siteMap.requestResponses(node -> {
            String url = node.url();
            int end = authorityEnd(url);
            if (end > 0) {
                String origin = url.substring(0, end).toLowerCase(Locale.ROOT);
                List<String> urls = samples.computeIfAbsent(origin, o -> new ArrayList<>());
                if (urls.size() < SAMPLES && segments.add(url.substring(0, segmentEnd(url, end)).toLowerCase(Locale.ROOT))) {
                    urls.add(url);
                }
            }
            return false;
        });
        Set<String> found = new LinkedHashSet<>();
        samples.forEach((origin, urls) -> {
            String host = host(origin);
            if (!host.isEmpty() && !found.contains(host) && urls.stream().anyMatch(inScope)) {
                found.add(host);
            }
        });
        return List.copyOf(found);
    }

    /** Where the authority of an http(s) URL ends, or -1 when it has none. Runs for every site map item, so no URI parsing. */
    static int authorityEnd(String url) {
        int start;
        if (url == null) {
            return -1;
        } else if (url.regionMatches(true, 0, "https://", 0, 8)) {
            start = 8;
        } else if (url.regionMatches(true, 0, "http://", 0, 7)) {
            start = 7;
        } else {
            return -1;
        }
        int end = nextDelimiter(url, start);
        return end == start ? -1 : end;
    }

    private static int segmentEnd(String url, int authorityEnd) {
        return authorityEnd == url.length() ? authorityEnd : nextDelimiter(url, authorityEnd + 1);
    }

    /** The host of a lower-case scheme://authority, without the port. */
    static String host(String origin) {
        String authority = origin.substring(origin.indexOf("://") + 3);
        int colon = authority.indexOf(':');
        return colon < 0 ? authority : authority.substring(0, colon);
    }

    /** https://host/ for an https URL on the default port, else null. Runs for every site map item, so no URI parsing. */
    static @Nullable String root(@Nullable String url) {
        if (url == null || !url.regionMatches(true, 0, "https://", 0, 8)) {
            return null;
        }
        String authority = url.substring(8, nextDelimiter(url, 8)).toLowerCase(Locale.ROOT);
        if (authority.endsWith(":443")) {
            authority = authority.substring(0, authority.length() - 4);
        }
        if (authority.isEmpty() || authority.indexOf(':') >= 0 || authority.indexOf('@') >= 0) {
            return null;
        }
        return "https://" + authority + "/";
    }

    /** The first "/", "?" or "#" at or after {@code from}, else the URL length. */
    private static int nextDelimiter(String url, int from) {
        int end = from;
        while (end < url.length() && "/?#".indexOf(url.charAt(end)) < 0) {
            end++;
        }
        return end;
    }
}
