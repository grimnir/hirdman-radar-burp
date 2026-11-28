package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

// The futures are not what these tests look at.
@SuppressWarnings("FutureReturnValueIgnored")
class SharedTimerTest {

    final List<String> errors = new CopyOnWriteArrayList<>();
    final List<Throwable> causes = new CopyOnWriteArrayList<>();
    final SharedTimer timer = new SharedTimer((m, e) -> {
        errors.add(m);
        causes.add(e);
    });

    @AfterEach
    void close() {
        timer.shutdownNow();
    }

    @Test
    void aPeriodicTaskThatThrowsKeepsRunning() throws Exception {
        // A plain ScheduledExecutorService cancels a periodic task for good once it throws.
        AtomicInteger runs = new AtomicInteger();
        CountDownLatch third = new CountDownLatch(3);
        IllegalStateException boom = new IllegalStateException("boom");
        timer.scheduleWithFixedDelay(() -> {
            runs.incrementAndGet();
            third.countDown();
            if (runs.get() == 1) {
                throw boom;
            }
        }, 1, 1, TimeUnit.MILLISECONDS);
        assertTrue(third.await(5, TimeUnit.SECONDS));
        assertEquals(List.of(SharedTimer.FAILED), errors);
        assertSame(boom, causes.get(0));
    }

    @Test
    void aPeriodicTaskThatThrowsAnErrorKeepsRunning() throws Exception {
        AtomicInteger runs = new AtomicInteger();
        CountDownLatch third = new CountDownLatch(3);
        StackOverflowError deep = new StackOverflowError("deep");
        timer.scheduleAtFixedRate(() -> {
            runs.incrementAndGet();
            third.countDown();
            if (runs.get() == 1) {
                throw deep;
            }
        }, 1, 1, TimeUnit.MILLISECONDS);
        assertTrue(third.await(5, TimeUnit.SECONDS));
        assertEquals(List.of(SharedTimer.FAILED), errors);
        assertSame(deep, causes.get(0));
    }

    @Test
    void aOneShotTaskThatThrowsAnErrorIsLoggedAndKeepsItsFuture() throws Exception {
        AssertionError broken = new AssertionError("broken");
        Runnable task = () -> {
            throw broken;
        };
        java.util.concurrent.ScheduledFuture<?> f = timer.schedule(task, 1, TimeUnit.MILLISECONDS);
        java.util.concurrent.ExecutionException e = org.junit.jupiter.api.Assertions.assertThrows(
                java.util.concurrent.ExecutionException.class, () -> f.get(5, TimeUnit.SECONDS));
        assertSame(broken, e.getCause());
        assertEquals(List.of(SharedTimer.FAILED), errors);
        CountDownLatch ran = new CountDownLatch(1);
        timer.execute(ran::countDown);
        assertTrue(ran.await(5, TimeUnit.SECONDS), "the thread goes on");
    }

    @Test
    void aFailingTaskDoesNotStopTheNextOne() throws Exception {
        CountDownLatch ran = new CountDownLatch(1);
        timer.execute(() -> {
            throw new IllegalStateException("first");
        });
        timer.schedule(ran::countDown, 1, TimeUnit.MILLISECONDS);
        assertTrue(ran.await(5, TimeUnit.SECONDS));
        assertEquals(List.of(SharedTimer.FAILED), errors);
    }

    @Test
    void oneDaemonThreadOfThePlugin() throws Exception {
        AtomicReference<Thread> thread = new AtomicReference<>();
        CountDownLatch ran = new CountDownLatch(2);
        Runnable note = () -> {
            thread.compareAndSet(null, Thread.currentThread());
            assertSame(thread.get(), Thread.currentThread());
            ran.countDown();
        };
        timer.execute(note);
        timer.schedule(note, 1, TimeUnit.MILLISECONDS);
        assertTrue(ran.await(5, TimeUnit.SECONDS));
        assertEquals("hirdman-radar-scheduler", thread.get().getName());
        assertTrue(thread.get().isDaemon());
        assertEquals(List.of(), errors);
    }

    @Test
    void afterShutdownNoDelayedTaskRuns() throws Exception {
        AtomicInteger runs = new AtomicInteger();
        timer.schedule(runs::incrementAndGet, 50, TimeUnit.MILLISECONDS);
        timer.shutdown();
        assertTrue(timer.awaitTermination(5, TimeUnit.SECONDS));
        // A part that schedules during unload is not told off with an exception.
        SharedTimer.later(timer, runs::incrementAndGet, java.time.Duration.ZERO);
        assertEquals(0, runs.get());
    }
}
