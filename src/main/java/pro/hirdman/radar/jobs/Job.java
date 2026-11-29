package pro.hirdman.radar.jobs;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostNames;

/** One plugin job as the Jobs strip shows it. State changes are reported to the queue. */
public final class Job {

    private static final AtomicLong IDS = new AtomicLong();
    /** How often a long wait looks at the wall clock, which goes on while the machine sleeps. */
    static final Duration CLOCK_CHECK = Duration.ofSeconds(10);

    private final long id = IDS.incrementAndGet();
    private final JobKind kind;
    private final @Nullable String domain;
    private final List<String> hosts;
    private final boolean rescan;
    private final boolean recheck;
    private final boolean force;
    private final Consumer<Job> onChange;

    private volatile JobState state = JobState.WAITING;
    private volatile String status = StatusText.waiting();
    private volatile CancelToken token = newToken();
    /** A waiting job the worker does not take yet: a re-check before its delay is up. */
    private volatile boolean held;
    /** How many sources of a finished domain check did not answer; 0 until the run ends. */
    private volatile int silentSources;
    /** Queued by the plugin itself (traffic, re-check), so jobs the user asks for go first. */
    private volatile boolean automatic;
    private boolean wakeRequested;

    Job(JobKind kind, @Nullable String domain, List<String> hosts, boolean rescan, boolean recheck, Consumer<Job> onChange) {
        this(kind, domain, hosts, rescan, recheck, false, onChange);
    }

    /**
     * Hosts are normalized and de-duplicated; invalid names are dropped. {@code recheck} jobs never spawn another;
     * {@code force} jobs send hosts checked in the last 24 h too.
     */
    Job(JobKind kind, @Nullable String domain, List<String> hosts, boolean rescan, boolean recheck, boolean force,
            Consumer<Job> onChange) {
        this.kind = kind;
        this.domain = domain == null ? null : HostNames.normalize(domain).orElse(domain);
        this.hosts = hosts.stream().map(HostNames::normalize).flatMap(Optional::stream).distinct().toList();
        this.rescan = rescan;
        this.recheck = recheck;
        this.force = force;
        this.onChange = onChange;
        this.automatic = recheck;
    }

    public long id() {
        return id;
    }

    public JobKind kind() {
        return kind;
    }

    /** The domain for domain jobs, null for host checks. */
    public @Nullable String domain() {
        return domain;
    }

    public List<String> hosts() {
        return hosts;
    }

    public boolean rescan() {
        return rescan;
    }

    boolean recheck() {
        return recheck;
    }

    public boolean force() {
        return force;
    }

    /** The same request: kind, domain, host set and force; rescan is not compared. */
    boolean sameWork(Job other) {
        return kind == other.kind && force == other.force && Objects.equals(domain, other.domain)
                && Set.copyOf(hosts).equals(Set.copyOf(other.hosts));
    }

    boolean automatic() {
        return automatic;
    }

    void automatic(boolean value) {
        automatic = value;
    }

    /** How a waiting job names this one: kind and label, as the Jobs strip shows them. */
    String displayName() {
        return kind.label() + ": " + label();
    }

    /** Null only for a domain job without a domain, which the queue never makes. */
    public @Nullable String label() {
        if (recheck) {
            return "Re-check failed";
        }
        if (kind == JobKind.CHECK_HOSTS) {
            return StatusText.hosts(hosts.size());
        }
        return domain;
    }

    public JobState state() {
        return state;
    }

    /** How many sources the server said did not answer during a finished domain check, each counted once. */
    public int silentSources() {
        return silentSources;
    }

    void silentSources(int n) {
        silentSources = Math.max(0, n);
    }

    public String status() {
        return status;
    }

    CancelToken token() {
        return token;
    }

    /** Runner updates; ignored once the job is cancelled, so a late answer cannot revive it, and when nothing changes. */
    void update(JobState newState, String newStatus) {
        synchronized (this) {
            if (state == JobState.CANCELLED || (state == newState && Objects.equals(status, newStatus))) {
                return;
            }
            state = newState;
            status = newStatus;
        }
        onChange.accept(this);
    }

    /** Marks the job cancelled; returns false if it had already finished. */
    boolean markCancelled(boolean notify) {
        synchronized (this) {
            if (state.finished()) {
                return false;
            }
            state = JobState.CANCELLED;
            status = StatusText.cancelled();
        }
        token.cancel();
        if (notify) {
            onChange.accept(this);
        }
        return true;
    }

    /** Keeps this waiting job from the worker until {@link #release}; the status says when it starts. */
    void hold(String waitStatus) {
        synchronized (this) {
            held = true;
            status = waitStatus;
        }
    }

    boolean held() {
        return held;
    }

    /** Sets the status of a job still waiting for a worker; false (and no change) for any other job. */
    boolean showWaiting(String text) {
        synchronized (this) {
            if (state != JobState.WAITING || held || status.equals(text)) {
                return false;
            }
            status = text;
        }
        return true;
    }

    /** Lets a held job run; false if it was not held or has been cancelled meanwhile. */
    boolean release() {
        synchronized (this) {
            if (!held) {
                return false;
            }
            held = false;
            if (state != JobState.WAITING) {
                return false;
            }
            status = StatusText.waiting();
        }
        onChange.accept(this);
        return true;
    }

    /** Puts a failed job back to waiting with a fresh token; false if it had not failed. */
    boolean resetForRetry() {
        synchronized (this) {
            if (state != JobState.FAILED) {
                return false;
            }
            token = newToken();
            state = JobState.WAITING;
            status = StatusText.waiting();
        }
        onChange.accept(this);
        return true;
    }

    synchronized void wake() {
        wakeRequested = true;
        notifyAll();
    }

    /** True while a wake waits to end the next pause; for tests. */
    synchronized boolean wakePending() {
        return wakeRequested;
    }

    void pause(Duration d) throws InterruptedException {
        pause(d, Clock.systemUTC(), System::nanoTime, CLOCK_CHECK);
    }

    /**
     * Waits {@code d} by the monotonic clock or by the wall clock, whichever ends first. The monotonic clock stands
     * still while the machine sleeps, so after a sleep the wall clock ends the wait; a wall clock set back does not
     * make it longer. The wall clock is looked at every {@code check}.
     */
    synchronized void pause(Duration d, Clock clock, LongSupplier nanoTime, Duration check) throws InterruptedException {
        long nanoEnd = nanoTime.getAsLong() + d.toNanos();
        Instant wallEnd = clock.instant().plus(d);
        while (!wakeRequested && !token.cancelled()) {
            long left = Math.min(nanoEnd - nanoTime.getAsLong(), nanosUntil(clock, wallEnd));
            if (left <= 0) {
                break;
            }
            TimeUnit.NANOSECONDS.timedWait(this, Math.min(left, check.toNanos()));
        }
        wakeRequested = false;
    }

    /** Time left until {@code end} by {@code clock}; zero or less once it has passed. */
    static long nanosUntil(Clock clock, Instant end) {
        Instant now = clock.instant();
        if (!now.isBefore(end)) {
            return 0;
        }
        try {
            return Duration.between(now, end).toNanos();
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    private CancelToken newToken() {
        CancelToken t = new CancelToken();
        t.onCancel(this::wake);
        return t;
    }
}
