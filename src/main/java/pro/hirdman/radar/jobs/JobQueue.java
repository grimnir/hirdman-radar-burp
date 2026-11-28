package pro.hirdman.radar.jobs;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.Threads;

/**
 * Plugin job queue on background threads, never on the Swing thread. Jobs with hosts run one at a time, so at most one
 * server job is live; subdomain searches and saved scans (one GET each, no server job) have a worker of their own.
 * Among jobs with hosts, those the user asks for go before traffic checks and re-checks.
 */
public final class JobQueue {

    /** Which worker runs a job. */
    private enum Lane {
        HOSTS, SUBDOMAINS;

        static Lane of(Job job) {
            // A subdomain search and a saved scan are one GET each, with no server job.
            return job.kind() == JobKind.FIND_SUBDOMAINS || job.kind() == JobKind.SAVED_SCAN ? SUBDOMAINS : HOSTS;
        }
    }

    private static final Duration CANCEL_DELETE_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration SHUTDOWN_BUDGET = Duration.ofSeconds(2);
    /** Finished jobs shown in the Jobs strip; older ones drop off, waiting and running ones always stay. */
    static final int KEEP_FINISHED = 50;

    /** Runs a task after a delay; tests pass their own clock. */
    @FunctionalInterface
    interface Timer {
        void schedule(Runnable task, Duration delay);
    }

    private final JobRunner runner;
    private final Consumer<Job> onChange;
    private final Timer timer;
    private final Runnable closeTimer;
    private final Clock clock;
    private final LongSupplier nanoTime;
    private final List<Job> jobs = new ArrayList<>();
    private final Thread worker;
    private final Thread subdomainWorker;
    private volatile boolean closed;
    /** Guarded by this: jobs wait in the list instead of running. */
    private boolean paused;
    /** Guarded by this: the job each worker runs now. */
    private final Map<Lane, Job> current = new EnumMap<>(Lane.class);
    /** The threads that delete server jobs of a cancel or of the unload; unload interrupts and waits for them. */
    private final Set<Thread> deletes = ConcurrentHashMap.newKeySet();

    /**
     * Re-checks wait on {@code timer}, the plugin's shared one: the queue never shuts it down, and a release due after
     * {@link #shutdown} does nothing.
     */
    // A delayed release cannot fail; the future is never read.
    @SuppressWarnings("FutureReturnValueIgnored")
    public JobQueue(JobRunner runner, Consumer<Job> onChange, ScheduledExecutorService timer) {
        this(runner, onChange, (task, delay) -> timer.schedule(task, delay.toNanos(), TimeUnit.NANOSECONDS), () -> { });
    }

    JobQueue(JobRunner runner, Consumer<Job> onChange, Timer timer, Runnable closeTimer) {
        this(runner, onChange, timer, closeTimer, Clock.system(ZoneId.systemDefault()), System::nanoTime);
    }

    JobQueue(JobRunner runner, Consumer<Job> onChange, Timer timer, Runnable closeTimer, Clock clock,
            LongSupplier nanoTime) {
        this.runner = runner;
        this.onChange = onChange;
        this.timer = timer;
        this.closeTimer = closeTimer;
        this.clock = clock;
        this.nanoTime = nanoTime;
        this.worker = Threads.daemon("hirdman-radar-jobs").newThread(() -> work(Lane.HOSTS));
        this.subdomainWorker = Threads.daemon("hirdman-radar-subdomains").newThread(() -> work(Lane.SUBDOMAINS));
        worker.start();
        subdomainWorker.start();
    }

    /** Queues a job, or returns the same one already waiting or running. */
    public Job submit(JobKind kind, @Nullable String domain, List<String> hosts, boolean rescan) {
        return add(new Job(kind, domain, hosts, rescan, false, this::changed));
    }

    /** A check of new hosts seen in traffic: it waits behind the jobs the user asks for. */
    public Job checkFromTraffic(List<String> hosts) {
        Job job = new Job(JobKind.CHECK_HOSTS, null, hosts, false, false, this::changed);
        job.automatic(true);
        return add(job);
    }

    /** A host check that also sends hosts checked in the last 24 h. */
    public Job checkAgain(List<String> hosts) {
        return add(new Job(JobKind.CHECK_HOSTS, null, hosts, false, false, true, this::changed));
    }

    /** What a plain check of these hosts would send; for the "more than 50" question. */
    public List<String> toSend(List<String> hosts) {
        return runner.toSend(hosts);
    }

    /** No job starts until {@link #resume}: jobs wait in the list, as while the saved results load. */
    public synchronized void pause() {
        paused = true;
    }

    public synchronized void resume() {
        paused = false;
        notifyAll();
    }

    /** Whether either worker runs a job now. */
    public synchronized boolean busy() {
        return !current.isEmpty();
    }

    public synchronized List<Job> jobs() {
        return List.copyOf(jobs);
    }

    /** Stops a waiting or running job; the server job, if any, is deleted in the background. */
    public void cancel(Job job) {
        if (!job.markCancelled(true)) {
            return;
        }
        // Read after markCancelled: a runner that sets the job later sees the cancel and deletes it itself.
        CancelToken.ServerJob serverJob = job.token().serverJob();
        if (serverJob != null) {
            startDelete("hirdman-radar-cancel",
                    () -> JobRunner.deleteQuietly(serverJob.radar(), serverJob.id(), CANCEL_DELETE_TIMEOUT));
        }
    }

    /** Ends the current wait of a retrying job. */
    public void retryNow(Job job) {
        if (job.state() == JobState.RETRYING) {
            job.wake();
        }
    }

    /** Puts a failed job back in the queue. */
    public void retry(Job job) {
        if (job.resetForRetry()) {
            Set<Job> waiting;
            synchronized (this) {
                notifyAll();
                waiting = showWaiting(Lane.of(job));
            }
            waiting.forEach(this::changed);
        }
    }

    /** Removes a finished job from the list; jobs still waiting or running stay. */
    public void remove(Job job) {
        boolean removed;
        synchronized (this) {
            removed = job.state().finished() && jobs.remove(job);
        }
        if (removed) {
            changed(job);
        }
    }

    /** Takes every finished job off the list; waiting and running ones stay. */
    public void removeFinished() {
        List<Job> gone;
        synchronized (this) {
            gone = jobs.stream().filter(j -> j.state().finished()).toList();
            jobs.removeAll(gone);
        }
        gone.forEach(this::changed);
    }

    /** Extension unload: cancels everything quietly and returns within about two seconds. */
    public void shutdown() {
        List<Job> all;
        List<Job> running;
        synchronized (this) {
            if (closed) {
                return;
            }
            closed = true;
            all = new ArrayList<>(jobs);
            running = new ArrayList<>(current.values());
            notifyAll();
        }
        closeTimer.run();
        all.forEach(j -> j.markCancelled(false));
        // Only jobs with hosts make server jobs, and one runs at a time; a subdomain search has none.
        List<CancelToken.ServerJob> serverJobs = running.stream().map(j -> j.token().serverJob())
                .filter(Objects::nonNull).toList();
        // Not waited for here but in awaitStopped: a hanging request may ignore the interrupt, and its run is cancelled anyway.
        worker.interrupt();
        subdomainWorker.interrupt();
        // The delete of a cancelled job is dropped: the server cancels a job nobody polls within a minute.
        deletes.forEach(Thread::interrupt);
        runner.close();
        if (!serverJobs.isEmpty()) {
            Thread delete = startDelete("hirdman-radar-unload", () -> serverJobs.forEach(
                    s -> JobRunner.deleteQuietly(s.radar(), s.id(), SHUTDOWN_BUDGET)));
            try {
                delete.join(SHUTDOWN_BUDGET.toMillis());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            delete.interrupt();
        }
    }

    private Thread startDelete(String name, Runnable delete) {
        Thread t = Threads.daemon(name).newThread(() -> {
            try {
                delete.run();
            } finally {
                deletes.remove(Thread.currentThread());
            }
        });
        deletes.add(t);
        t.start();
        return t;
    }

    /**
     * Unload, after {@link #shutdown}: waits up to {@code wait} for the workers, the request threads and the deletes to
     * end; true when they all did. Only a request that ignores the interrupt can outlast it.
     */
    public boolean awaitStopped(Duration wait) {
        long end = System.nanoTime() + wait.toNanos();
        try {
            for (Thread t : List.of(worker, subdomainWorker)) {
                t.join(millisLeft(end));
            }
            for (Thread t : List.copyOf(deletes)) {
                t.join(millisLeft(end));
            }
            runner.awaitClosed(Duration.ofNanos(Math.max(0, end - System.nanoTime())));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return !worker.isAlive() && !subdomainWorker.isAlive() && deletes.isEmpty() && runner.closed();
    }

    private static long millisLeft(long end) {
        return Math.max(1, TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime()));
    }

    /** Waits for both workers to end after {@link #shutdown}; for tests. */
    boolean awaitWorker(Duration d) throws InterruptedException {
        long end = System.nanoTime() + d.toNanos();
        worker.join(Math.max(1, d.toMillis()));
        subdomainWorker.join(millisLeft(end));
        return !worker.isAlive() && !subdomainWorker.isAlive();
    }

    private void work(Lane lane) {
        while (true) {
            Job job;
            try {
                job = take(lane);
            } catch (InterruptedException e) {
                return;
            }
            if (job == null) {
                return;
            }
            List<String> again = run(job);
            boolean pruned;
            Set<Job> waiting;
            synchronized (this) {
                current.remove(lane);
                pruned = pruneFinished();
                // Until the next job starts (none while paused), no job is named as the one they wait for.
                waiting = showWaiting(lane);
            }
            if (pruned) {
                changed(job);
            }
            waiting.forEach(this::changed);
            if (!again.isEmpty()) {
                scheduleRecheck(again);
            }
        }
    }

    /** Whatever the run throws, the job ends and the worker goes on with the next one. */
    private List<String> run(Job job) {
        try {
            return runner.run(job, job.token());
        } catch (Throwable t) {
            // An Error (stack overflow, out of memory, a missing class) used to end the only worker silently.
            job.update(JobState.FAILED, StatusText.failed(JobRunner.CRASHED));
            try {
                runner.crashed(job, t);
            } catch (Throwable again) {
                // Logging failed too; the job is already marked failed.
            }
            return List.of();
        }
    }

    private boolean pruneFinished() {
        long extra = jobs.stream().filter(j -> j.state().finished()).count() - KEEP_FINISHED;
        boolean pruned = false;
        for (Iterator<Job> it = jobs.iterator(); extra > 0 && it.hasNext();) {
            if (it.next().state().finished()) {
                it.remove();
                extra--;
                pruned = true;
            }
        }
        return pruned;
    }

    /** The next waiting job of the lane, or null once the queue is closed. */
    private @Nullable Job take(Lane lane) throws InterruptedException {
        Job next;
        Set<Job> waiting;
        synchronized (this) {
            while (true) {
                if (closed) {
                    return null;
                }
                next = paused ? null : nextWaiting(lane);
                if (next != null) {
                    break;
                }
                wait();
            }
            current.put(lane, next);
            waiting = showWaiting(lane);
        }
        waiting.forEach(this::changed);
        return next;
    }

    /** Jobs the user asked for first, then the plugin's own; in the order they came within each. */
    private @Nullable Job nextWaiting(Lane lane) {
        Job firstAutomatic = null;
        for (Job j : jobs) {
            if (Lane.of(j) != lane || j.state() != JobState.WAITING || j.held()) {
                continue;
            }
            if (!j.automatic()) {
                return j;
            }
            if (firstAutomatic == null) {
                firstAutomatic = j;
            }
        }
        return firstAutomatic;
    }

    /** Guarded by this: names the running job in the status of the jobs waiting for it; returns the changed ones. */
    private Set<Job> showWaiting(Lane lane) {
        Job running = current.get(lane);
        String text = running == null ? StatusText.waiting() : StatusText.waitingFor(running.displayName());
        Set<Job> changed = new LinkedHashSet<>();
        for (Job j : jobs) {
            if (j != running && Lane.of(j) == lane && j.showWaiting(text)) {
                changed.add(j);
            }
        }
        return changed;
    }

    /** Hosts the server could not check get one more try, as a job of their own that waits in the list, cancellable. */
    private void scheduleRecheck(List<String> hosts) {
        if (closed) {
            return;
        }
        Job recheck = new Job(JobKind.CHECK_HOSTS, null, hosts, false, true, this::changed);
        long nanoDue = nanoTime.getAsLong() + JobRunner.RECHECK_DELAY.toNanos();
        Instant wallDue = clock.instant().plus(JobRunner.RECHECK_DELAY);
        recheck.hold(StatusText.recheckAt(wallDue, clock.getZone()));
        if (add(recheck) != recheck) {
            return;
        }
        releaseWhenDue(recheck, nanoDue, wallDue);
    }

    /**
     * Lets the re-check go once either clock passes its time. The timer counts monotonic time, which stands still
     * while the machine sleeps, so it wakes at least every {@link Job#CLOCK_CHECK} to look at the wall clock.
     */
    private void releaseWhenDue(Job recheck, long nanoDue, Instant wallDue) {
        if (closed || recheck.state() != JobState.WAITING) {
            return;
        }
        long left = Math.min(nanoDue - nanoTime.getAsLong(), Job.nanosUntil(clock, wallDue));
        if (left <= 0) {
            release(recheck);
            return;
        }
        try {
            timer.schedule(() -> releaseWhenDue(recheck, nanoDue, wallDue),
                    Duration.ofNanos(Math.min(left, Job.CLOCK_CHECK.toNanos())));
        } catch (RejectedExecutionException e) {
            // Unloading: the queue is closed and the job cancelled.
        }
    }

    private void release(Job recheck) {
        if (recheck.release()) {
            Set<Job> waiting;
            synchronized (this) {
                notifyAll();
                waiting = showWaiting(Lane.of(recheck));
            }
            waiting.forEach(this::changed);
        }
    }

    /** Queues the job unless the queue is closed; an active job doing the same work is returned instead. */
    private Job add(Job job) {
        Job same;
        Set<Job> waiting = Set.of();
        synchronized (this) {
            if (closed) {
                return job;
            }
            // A held re-check does not swallow a check the user asks for now.
            same = jobs.stream().filter(j -> !j.state().finished() && !j.held() && j.sameWork(job)).findFirst().orElse(null);
            if (same == null) {
                jobs.add(job);
                notifyAll();
                waiting = showWaiting(Lane.of(job));
            } else if (!job.automatic()) {
                // The user asks for a check the plugin queued: it goes with the user's jobs now.
                same.automatic(false);
            }
        }
        if (same != null) {
            runner.alreadyQueued(same);
            return same;
        }
        runner.queued(job);
        changed(job);
        waiting.stream().filter(j -> j != job).forEach(this::changed);
        return job;
    }

    private void changed(Job job) {
        if (!closed) {
            onChange.accept(job);
        }
    }
}
