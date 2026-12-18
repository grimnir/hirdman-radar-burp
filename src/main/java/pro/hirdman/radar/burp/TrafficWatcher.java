package pro.hirdman.radar.burp;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.jobs.Job;
import pro.hirdman.radar.jobs.JobQueue;
import pro.hirdman.radar.jobs.JobState;
import pro.hirdman.radar.traffic.NewHostBatcher;

/** Read-only look at Burp's traffic: notes in-scope hosts, never changes a request or a response. */
public final class TrafficWatcher implements HttpHandler {

    static final long PERIOD_SECONDS = 60;
    /** How stale the "watch traffic" setting may be on the request path; each drain reads it afresh. */
    static final Duration SETTING_CACHE = Duration.ofSeconds(1);
    /** Raw host names noted since the last drain; past this many the set starts over. */
    static final int MAX_NOTED = 10_000;

    private final NewHostBatcher batcher;
    private final BooleanSupplier enabled;
    private final CachedFlag watching;
    /** In-scope hosts already offered since the last drain: their requests skip the scope check and the batcher. */
    private final Set<String> noted = ConcurrentHashMap.newKeySet();
    private final JobQueue queue;
    private final BiConsumer<String, Throwable> error;
    private final AtomicBoolean loggedSkip = new AtomicBoolean();
    private final AtomicBoolean loggedResponse = new AtomicBoolean();
    private final Consumer<HttpResponseReceived> responses;
    private final Function<HttpRequestToBeSent, RequestToBeSentAction> passRequest;
    private final Supplier<RequestToBeSentAction> dropRequest;
    private final OwnRequests own;
    private final BooleanSupplier paused;
    private final Consumer<Boolean> waiting;
    /** Last state told to {@code waiting}; only the drain thread touches it. */
    private boolean told;
    private final Function<HttpResponseReceived, ResponseReceivedAction> passResponse;
    private final RepeatedFailure drainFailure;
    private final ScheduledExecutorService timer;
    /** Guarded by this: the periodic drain on the shared timer, null until started. */
    private @Nullable ScheduledFuture<?> drains;
    /** Guarded by this: after unload the watcher never starts, though the saved results finish loading later. */
    private boolean closed;
    private volatile @Nullable Job last;
    /** Hears the host of every request Burp sends except the extensions' own; set once before the first request. */
    private volatile Consumer<String> hostSeen = h -> { };

    /**
     * {@code enabled} is read at most once a second on the request path and at every drain. {@code notes} takes log lines
     * without a stack, {@code error} failures with theirs. {@code responses} gets every response except the plugin's own, on
     * Burp's threads, whatever {@code enabled} says: it only queues them ({@link ResponseChecks}) and sends
     * nothing. The drain runs on {@code timer}, the
     * plugin's shared one, which this watcher never shuts down. {@code own} finds the plugin's own calls that carry
     * credentials, and they are dropped. {@code paused}: Burp's task execution is paused, so the drain waits;
     * {@code waiting} hears when that wait starts and ends, whatever thread.
     */
    public TrafficWatcher(NewHostBatcher batcher, BooleanSupplier enabled, JobQueue queue, Consumer<String> notes,
            BiConsumer<String, Throwable> error, Consumer<HttpResponseReceived> responses, ScheduledExecutorService timer,
            OwnRequests own, BooleanSupplier paused, Consumer<Boolean> waiting) {
        this(batcher, enabled, queue, notes, error, responses, RequestToBeSentAction::continueWith,
                ResponseReceivedAction::continueWith, System::nanoTime, timer, own, RequestToBeSentAction::drop, paused, waiting);
    }

    /** The pass-through factories work only inside Burp, so tests hand in their own, and a clock. */
    TrafficWatcher(NewHostBatcher batcher, BooleanSupplier enabled, JobQueue queue, Consumer<String> notes,
            BiConsumer<String, Throwable> error, Consumer<HttpResponseReceived> responses,
            Function<HttpRequestToBeSent, RequestToBeSentAction> passRequest,
            Function<HttpResponseReceived, ResponseReceivedAction> passResponse, LongSupplier nanoTime,
            ScheduledExecutorService timer, OwnRequests own, Supplier<RequestToBeSentAction> dropRequest, BooleanSupplier paused,
            Consumer<Boolean> waiting) {
        this.own = own;
        this.dropRequest = dropRequest;
        this.paused = paused;
        this.waiting = waiting;
        this.batcher = batcher;
        this.timer = timer;
        this.enabled = enabled;
        this.watching = new CachedFlag(enabled, SETTING_CACHE);
        this.queue = queue;
        this.error = error;
        this.responses = responses;
        this.passRequest = passRequest;
        this.passResponse = passResponse;
        this.drainFailure = new RepeatedFailure("Hirdman Radar: traffic check failed", "Hirdman Radar: traffic check works again",
                notes, error, nanoTime);
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        // The plugin's own calls to the radar server come from EXTENSIONS and are never noted, and one that carries
        // credentials is dropped; Intruder, Scanner and Sequencer only repeat hosts already seen. Burp AI's hosts are
        // noted like a person's.
        try {
            if (own.shouldDrop(request)) {
                return dropRequest.get();
            }
            if (!request.toolSource().isFromTool(ToolType.EXTENSIONS)) {
                hostSeen.accept(request.httpService().host());
            }
            if (watching.get() && !request.toolSource().isFromTool(ToolType.EXTENSIONS, ToolType.INTRUDER, ToolType.SCANNER,
                    ToolType.SEQUENCER)) {
                note(request);
            }
        } catch (RuntimeException e) {
            // Burp's own thread: never throw back, and log only the first failure.
            if (!loggedSkip.getAndSet(true)) {
                error.accept("Hirdman Radar: traffic check skipped a request", e);
            }
        }
        return passRequest.apply(request);
    }

    /** Reads only the host name of each request, whatever the traffic setting says; nothing is sent. */
    public void onHost(Consumer<String> listener) {
        hostSeen = listener;
    }

    /** Scope can depend on the path, so only an in-scope answer is remembered. */
    private void note(HttpRequestToBeSent request) {
        String host = request.httpService().host();
        if (host == null || noted.contains(host) || !request.isInScope()) {
            return;
        }
        if (noted.size() >= MAX_NOTED) {
            noted.clear();
        }
        noted.add(host);
        batcher.offer(host, true);
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        try {
            // Intruder, Scanner, Sequencer and Burp AI send pages in volume; their responses are not worth parsing.
            if (!response.toolSource().isFromTool(ToolType.EXTENSIONS, ToolType.INTRUDER, ToolType.SCANNER, ToolType.SEQUENCER,
                    ToolType.BURP_AI)) {
                responses.accept(response);
            }
        } catch (RuntimeException e) {
            if (!loggedResponse.getAndSet(true)) {
                error.accept("Hirdman Radar: login page check skipped a response", e);
            }
        }
        return passResponse.apply(response);
    }

    /** Starts the drain every {@link #PERIOD_SECONDS} on the shared timer; the drain only queues a job, it never waits. */
    public synchronized void start() {
        if (drains == null && !closed) {
            try {
                drains = timer.scheduleAtFixedRate(() -> drainSafely(Instant.now()), PERIOD_SECONDS, PERIOD_SECONDS,
                        TimeUnit.SECONDS);
            } catch (RejectedExecutionException e) {
                // Unloading: the shared timer is shut down.
            }
        }
    }

    /** Extension unload: stops the drain; the shared timer goes on for the others until it is shut down last. */
    public synchronized void close() {
        closed = true;
        if (drains != null) {
            drains.cancel(false);
        }
    }

    synchronized boolean running() {
        return drains != null && !drains.isDone();
    }

    /** One timer tick; an exception here would stop the timer for good, so it is logged instead, quietly when it repeats. */
    void drainSafely(Instant now) {
        try {
            drainNow(now);
        } catch (RuntimeException e) {
            drainFailure.failed(e);
            return;
        }
        drainFailure.worked();
    }

    void drainNow(Instant now) {
        noted.clear();
        Job previous = last;
        if (previous != null && previous.state().finished()) {
            settle(previous);
            last = null;
            previous = null;
        }
        if (!enabled.getAsBoolean()) {
            batcher.clear();
            tell(false);
            return;
        }
        // Paused tasks in Burp are paused here too: the hosts stay in the batcher for the first drain after the resume.
        boolean wait = paused.getAsBoolean();
        tell(wait);
        if (wait) {
            return;
        }
        // While the last check waits (hourly limit, busy server), new hosts stay in the batcher instead of piling up jobs.
        if (previous != null) {
            return;
        }
        List<String> hosts = batcher.drain(now);
        if (!hosts.isEmpty()) {
            last = queue.checkFromTraffic(hosts);
        }
    }

    private void tell(boolean wait) {
        if (wait != told) {
            told = wait;
            waiting.accept(wait);
        }
    }

    /** Only a finished check keeps its hosts out for a day: a failed one queues them again, a cancelled one lets go. */
    private void settle(Job job) {
        if (job.state() == JobState.FAILED) {
            batcher.retry(job.hosts());
        } else if (job.state() == JobState.CANCELLED) {
            batcher.forget(job.hosts());
        }
    }
}
