package pro.hirdman.radar.ui;

import java.time.Duration;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Supplier;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.Threads;

/**
 * The tab's background work on at most two threads, stopped at unload. A task that ignores the interrupt still reaches
 * neither Burp nor the server: its calls go through {@link #guard} and {@link #ifOpen}, which check the closed flag.
 */
final class TabTasks implements Executor {

    static final int THREADS = 2;
    /** Idle threads end after this, so a quiet tab holds none. */
    private static final Duration IDLE = Duration.ofSeconds(30);

    private final Executor run;
    private final @Nullable ExecutorService own;
    private volatile boolean closed;

    private TabTasks(Executor run, @Nullable ExecutorService own) {
        this.run = run;
        this.own = own;
    }

    static TabTasks threads() {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(THREADS, THREADS, IDLE.toSeconds(), TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(), Threads.daemon("hirdman-radar-ui"));
        pool.allowCoreThreadTimeOut(true);
        return new TabTasks(pool, pool);
    }

    /** Tasks run on {@code run}; for tests, which run them in place or by hand. */
    static TabTasks on(Executor run) {
        return new TabTasks(run, null);
    }

    /** After {@link #close}, tasks are dropped; a task queued before it does not start. */
    @Override
    public void execute(Runnable task) {
        if (closed) {
            return;
        }
        try {
            run.execute(() -> {
                if (!closed) {
                    task.run();
                }
            });
        } catch (RejectedExecutionException e) {
            // Unloading.
        }
    }

    boolean closed() {
        return closed;
    }

    /** Unload: queued tasks are dropped and running ones interrupted; true when they all ended within {@code wait}. */
    boolean close(Duration wait) {
        closed = true;
        ExecutorService service = own;
        if (service == null) {
            return true;
        }
        service.shutdownNow();
        try {
            return service.awaitTermination(wait.toNanos(), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /** {@code call}, or {@code whenClosed} without calling it once the tab is closed. */
    <T> Supplier<T> guard(Supplier<T> call, T whenClosed) {
        return () -> closed ? whenClosed : call.get();
    }

    <A, R> Function<A, R> guard(Function<A, R> call, R whenClosed) {
        return a -> closed ? whenClosed : call.apply(a);
    }

    void ifOpen(Runnable call) {
        if (!closed) {
            call.run();
        }
    }
}
