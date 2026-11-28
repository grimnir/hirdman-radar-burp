package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(20)
class TabTasksTest {

    final Set<Thread> before = Set.copyOf(Thread.getAllStackTraces().keySet());
    final List<String> calls = new CopyOnWriteArrayList<>();
    final TabTasks tasks = TabTasks.threads();

    @AfterEach
    void tearDown() {
        tasks.close(Duration.ofSeconds(2));
    }

    List<String> uiThreads() {
        return Thread.getAllStackTraces().keySet().stream().filter(t -> !before.contains(t) && t.isAlive())
                .map(Thread::getName).filter(n -> n.equals("hirdman-radar-ui")).toList();
    }

    @Test
    void tasksRunOnAtMostTwoNamedThreads() throws Exception {
        CountDownLatch running = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        List<String> names = new CopyOnWriteArrayList<>();
        for (int i = 0; i < 3; i++) {
            tasks.execute(() -> {
                names.add(Thread.currentThread().getName());
                running.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
        }
        assertTrue(running.await(5, TimeUnit.SECONDS));
        assertEquals(2, uiThreads().size(), uiThreads().toString());
        release.countDown();
        for (int i = 0; i < 500 && names.size() < 3; i++) {
            Thread.sleep(10);
        }
        assertEquals(List.of("hirdman-radar-ui", "hirdman-radar-ui", "hirdman-radar-ui"), names);
    }

    @Test
    void afterCloseANewTaskDoesNotStart() {
        assertTrue(tasks.close(Duration.ofSeconds(2)));
        tasks.execute(() -> calls.add("ran"));
        assertTrue(tasks.closed());
        assertEquals(List.of(), calls);
        assertEquals(List.of(), uiThreads());
    }

    @Test
    void closeInterruptsARunningTaskAndWaitsForIt() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        tasks.execute(() -> {
            started.countDown();
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException e) {
                calls.add("interrupted");
            }
        });
        assertTrue(started.await(5, TimeUnit.SECONDS));
        assertTrue(tasks.close(Duration.ofSeconds(2)), "the task ended within the wait");
        assertEquals(List.of("interrupted"), calls);
        assertEquals(List.of(), uiThreads());
    }

    @Test
    void aStartedTaskThatIgnoresTheInterruptDoesNotReachBurpAfterClose() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Supplier<String> burp = tasks.guard(() -> {
            calls.add("burp");
            return "answer";
        }, "closed");
        List<String> got = new CopyOnWriteArrayList<>();
        tasks.execute(() -> {
            started.countDown();
            // A Burp call that does not end on an interrupt.
            boolean done = false;
            while (!done) {
                try {
                    done = release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    // Ignored, as Burp may do.
                }
            }
            got.add(burp.get());
            tasks.ifOpen(() -> calls.add("scope"));
        });
        assertTrue(started.await(5, TimeUnit.SECONDS));
        assertFalse(tasks.close(Duration.ofMillis(100)), "the task is still running");
        release.countDown();
        for (int i = 0; i < 500 && got.isEmpty(); i++) {
            Thread.sleep(10);
        }
        assertEquals(List.of("closed"), got);
        assertEquals(List.of(), calls);
    }

    @Test
    void anOpenGuardCallsThrough() {
        TabTasks direct = TabTasks.on(Runnable::run);
        assertEquals("answer", direct.guard(() -> "answer", "closed").get());
        assertEquals(3, direct.guard((Integer n) -> n + 1, -1).apply(2));
        direct.close(Duration.ZERO);
        assertEquals("closed", direct.guard(() -> "answer", "closed").get());
        assertEquals(-1, direct.guard((Integer n) -> n + 1, -1).apply(2));
    }
}
