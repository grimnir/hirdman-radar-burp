package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.ProxyHistoryFilter;
import java.time.Duration;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;

/**
 * Marks the Proxy history items a host already had when its check gave High or Medium, by the same rules as
 * {@link ProxyHighlight}. Hosts are collected only while the setting is on, and every {@link #PERIOD} the batch gets one
 * walk of the history on the Burp thread. The filter changes the annotations of the items it is handed and returns false,
 * so Burp builds no list and the plugin keeps no item. Nothing is sent anywhere.
 */
public final class HistoryMarks {

    static final Duration PERIOD = Duration.ofSeconds(30);
    /** A walk longer than {@link #SLOW_WALK} means a large history: the next one waits this long. */
    static final Duration SLOW_PERIOD = Duration.ofMinutes(5);
    static final Duration SLOW_WALK = Duration.ofMillis(300);

    private final Consumer<ProxyHistoryFilter> history;
    private final ResultStore store;
    private final BooleanSupplier enabled;
    private final Executor burpThread;
    private final ScheduledExecutorService timer;
    private final BiConsumer<String, Throwable> error;
    private final AtomicBoolean logged = new AtomicBoolean();
    /** Guarded by this: lower-case hosts waiting for the next walk. */
    private final Set<String> pending = new LinkedHashSet<>();
    private @Nullable ScheduledFuture<?> ticks;
    private volatile boolean closed;
    private final LongSupplier nanoTime;
    /** No walk starts before this time. */
    private volatile long notBefore;
    /** Whether a walk was ever made; the clock may be negative, so zero is no start value. */
    private volatile boolean walked;

    public HistoryMarks(MontoyaApi api, ResultStore store, BooleanSupplier enabled, Executor burpThread,
            ScheduledExecutorService timer, BiConsumer<String, Throwable> error) {
        this(walker(api), store, enabled, burpThread, timer, error, System::nanoTime);
    }

    /** Burp's list comes back empty because the filter takes every item itself. */
    @SuppressWarnings("ReturnValueIgnored")
    private static Consumer<ProxyHistoryFilter> walker(MontoyaApi api) {
        return filter -> api.proxy().history(filter);
    }

    HistoryMarks(Consumer<ProxyHistoryFilter> history, ResultStore store, BooleanSupplier enabled, Executor burpThread,
            ScheduledExecutorService timer, BiConsumer<String, Throwable> error, LongSupplier nanoTime) {
        this.nanoTime = nanoTime;
        this.history = history;
        this.store = store;
        this.enabled = enabled;
        this.burpThread = burpThread;
        this.timer = timer;
        this.error = error;
    }

    /** A checked row: its host waits for the next walk when the setting is on and the risk is High or Medium. */
    public void offer(HostResult row) {
        if ((row.risk() == Risk.HIGH || row.risk() == Risk.MEDIUM) && enabled.getAsBoolean()) {
            synchronized (this) {
                if (!closed) {
                    pending.add(row.host().toLowerCase(Locale.ROOT));
                }
            }
        }
    }

    /** Starts the periodic check on the shared timer; it only hands a walk to the Burp thread when hosts are waiting. */
    public synchronized void start() {
        if (ticks == null && !closed) {
            try {
                ticks = timer.scheduleWithFixedDelay(this::tick, PERIOD.toSeconds(), PERIOD.toSeconds(), TimeUnit.SECONDS);
            } catch (RejectedExecutionException e) {
                // Unloading: the shared timer is shut down.
            }
        }
    }

    /** Extension unload: no more ticks, and the waiting hosts are dropped. */
    public synchronized void close() {
        closed = true;
        pending.clear();
        if (ticks != null) {
            ticks.cancel(false);
        }
    }

    synchronized boolean running() {
        return ticks != null && !ticks.isDone();
    }

    void tick() {
        synchronized (this) {
            if (closed || pending.isEmpty() || (walked && nanoTime.getAsLong() - notBefore < 0)) {
                return;
            }
        }
        burpThread.execute(this::walk);
    }

    private void walk() {
        Set<String> hosts;
        synchronized (this) {
            hosts = new HashSet<>(pending);
            pending.clear();
            if (closed) {
                return;
            }
        }
        // Turned off meanwhile: the batch is dropped, the user wanted no marks.
        if (hosts.isEmpty() || !enabled.getAsBoolean()) {
            return;
        }
        long start = nanoTime.getAsLong();
        history.accept(item -> {
            if (closed) {
                return false;
            }
            try {
                String host = item.httpService().host();
                if (host != null && hosts.contains(host.toLowerCase(Locale.ROOT))) {
                    Optional<HostResult> row = store.peek(host);
                    ProxyHighlight.Mark mark = row.isPresent() ? ProxyHighlight.mark(item.annotations(), row) : null;
                    if (mark != null) {
                        ProxyHighlight.apply(item.annotations(), mark);
                    }
                }
            } catch (RuntimeException e) {
                // One odd item must not stop the walk; the first failure is logged.
                if (!logged.getAndSet(true)) {
                    error.accept("Hirdman Radar: Proxy history marks skipped an item", e);
                }
            }
            return false;
        });
        long took = nanoTime.getAsLong() - start;
        // A second under the period, so the tick that comes one period after this walk's start is not turned away.
        notBefore = start + (took > SLOW_WALK.toNanos() ? SLOW_PERIOD : PERIOD).minusSeconds(1).toNanos();
        walked = true;
    }
}
