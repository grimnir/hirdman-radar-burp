package pro.hirdman.radar.burp;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import pro.hirdman.radar.Threads;

/**
 * The plugin's one timer thread, shared by the save timer, the traffic check, the job queue's re-checks and the gathering of
 * site map and issue batches. Only short tasks run here: work that calls the server or Burp is handed on to its own thread.
 * A task that throws is logged and the timer goes on; a periodic one keeps its schedule instead of being cancelled. Unload
 * shuts it down last, and delayed tasks do not run after that.
 */
public final class SharedTimer extends ScheduledThreadPoolExecutor {

    static final String FAILED = "Hirdman Radar: a timer task failed";

    private final BiConsumer<String, Throwable> error;

    public SharedTimer(BiConsumer<String, Throwable> error) {
        super(1, Threads.daemon("hirdman-radar-scheduler"));
        this.error = error;
        // A cancelled task (a closed part) leaves the queue at once instead of holding its objects until it was due.
        setRemoveOnCancelPolicy(true);
        setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
    }

    // execute and submit go through schedule, so every task is guarded once.
    @Override
    public ScheduledFuture<?> schedule(Runnable command, long delay, TimeUnit unit) {
        return super.schedule(guard(command), delay, unit);
    }

    @Override
    public ScheduledFuture<?> scheduleAtFixedRate(Runnable command, long initialDelay, long period, TimeUnit unit) {
        return super.scheduleAtFixedRate(guard(command), initialDelay, period, unit);
    }

    @Override
    public ScheduledFuture<?> scheduleWithFixedDelay(Runnable command, long initialDelay, long delay, TimeUnit unit) {
        return super.scheduleWithFixedDelay(guard(command), initialDelay, delay, unit);
    }

    /** Runs {@code task} once after {@code delay} on {@code timer}; after unload it is dropped. */
    // A task on the shared timer logs its own failures; the future is never read.
    @SuppressWarnings("FutureReturnValueIgnored")
    public static void later(ScheduledExecutorService timer, Runnable task, Duration delay) {
        try {
            timer.schedule(task, delay.toNanos(), TimeUnit.NANOSECONDS);
        } catch (RejectedExecutionException e) {
            // Unloading.
        }
    }

    private Runnable guard(Runnable task) {
        Objects.requireNonNull(task);
        return () -> {
            try {
                task.run();
            } catch (RuntimeException e) {
                error.accept(FAILED, e);
            }
        };
    }
}
