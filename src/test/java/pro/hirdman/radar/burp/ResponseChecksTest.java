package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.handler.HttpResponseReceived;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(10)
class ResponseChecksTest {

    final List<String> errors = new CopyOnWriteArrayList<>();
    final List<String> notes = new CopyOnWriteArrayList<>();
    final List<String> read = new CopyOnWriteArrayList<>();
    final ManualExecutor executor = new ManualExecutor();

    /** Runs nothing until told to, so a test sees what the proxy thread did before the background one. */
    static final class ManualExecutor extends AbstractExecutorService {
        final Queue<Runnable> tasks = new ArrayDeque<>();
        boolean shut;

        @Override
        public void execute(Runnable task) {
            if (shut) {
                throw new java.util.concurrent.RejectedExecutionException();
            }
            tasks.add(task);
        }

        void runAll() {
            for (Runnable t; (t = tasks.poll()) != null; ) {
                t.run();
            }
        }

        @Override
        public void shutdown() {
            shut = true;
        }

        @Override
        public List<Runnable> shutdownNow() {
            shut = true;
            List<Runnable> left = List.copyOf(tasks);
            tasks.clear();
            return left;
        }

        @Override
        public boolean isShutdown() {
            return shut;
        }

        @Override
        public boolean isTerminated() {
            return shut && tasks.isEmpty();
        }

        @Override
        public boolean awaitTermination(long timeout, TimeUnit unit) {
            return isTerminated();
        }
    }

    ResponseReader reader(String name, Predicate<HttpResponseReceived> wants) {
        return new ResponseReader() {
            @Override
            public boolean wants(HttpResponseReceived response) {
                return wants.test(response);
            }

            @Override
            public void accept(HttpResponseReceived response) {
                read.add(name + " on " + Thread.currentThread().getName());
            }
        };
    }

    static HttpResponseReceived response(int length) {
        ByteArray bytes = Fakes.fake(ByteArray.class, Map.of("length", length));
        return Fakes.fake(HttpResponseReceived.class, Map.of("toByteArray", bytes));
    }

    ResponseChecks checks(ResponseReader... readers) {
        return new ResponseChecks(List.of(readers), executor, (m, e) -> errors.add(m), notes::add);
    }

    @Test
    void theCallerOnlyQueuesAndTheReadersRunLater() {
        ResponseChecks c = checks(reader("login", r -> true), reader("harvest", r -> true));
        c.accept(response(100));
        assertEquals(List.of(), read, "nothing is read on Burp's thread");
        executor.runAll();
        assertEquals(2, read.size(), read.toString());
        assertTrue(read.get(0).startsWith("login"));
        assertTrue(read.get(1).startsWith("harvest"));
    }

    @Test
    void aResponseNoReaderWantsIsNotQueued() {
        ResponseChecks c = checks(reader("login", r -> false), reader("harvest", r -> false));
        c.accept(response(100));
        assertTrue(executor.tasks.isEmpty());
    }

    @Test
    void onlyTheReadersThatWantTheResponseReadIt() {
        ResponseChecks c = checks(reader("login", r -> false), reader("harvest", r -> true));
        c.accept(response(100));
        executor.runAll();
        assertEquals(1, read.size());
        assertTrue(read.get(0).startsWith("harvest"));
    }

    @Test
    void pastTheQueueLimitResponsesAreSkippedAndTheSkipIsNotedOnce() {
        ResponseChecks c = checks(reader("login", r -> true));
        for (int i = 0; i < ResponseChecks.MAX_QUEUED + 5; i++) {
            c.accept(response(10));
        }
        assertEquals(ResponseChecks.MAX_QUEUED, executor.tasks.size());
        assertEquals(1, notes.size(), notes.toString());
        executor.runAll();
        c.accept(response(10));
        assertEquals(1, executor.tasks.size(), "room again once the queue is read");
    }

    @Test
    void pastTheByteLimitResponsesAreSkipped() {
        ResponseChecks c = checks(reader("login", r -> true));
        int big = (int) LoginWatch.MAX_BODY;
        int fit = (int) (ResponseChecks.MAX_QUEUED_BYTES / big);
        for (int i = 0; i <= fit; i++) {
            c.accept(response(big));
        }
        assertEquals(fit, executor.tasks.size());
        executor.runAll();
        c.accept(response(big));
        assertEquals(1, executor.tasks.size(), "the bytes are given back once read");
    }

    @Test
    void aFailingReaderIsLoggedOnceAndTheNextStillReads() {
        ResponseReader failing = new ResponseReader() {
            @Override
            public boolean wants(HttpResponseReceived response) {
                return true;
            }

            @Override
            public void accept(HttpResponseReceived response) {
                throw new IllegalStateException("odd page");
            }
        };
        ResponseChecks c = checks(failing, reader("harvest", r -> true));
        c.accept(response(10));
        c.accept(response(10));
        executor.runAll();
        assertEquals(2, read.size());
        assertEquals(1, errors.size(), errors.toString());
    }

    @Test
    void aFailingWantsSkipsThatReaderOnly() {
        ResponseChecks c = checks(reader("login", r -> {
            throw new IllegalStateException("odd");
        }), reader("harvest", r -> true));
        c.accept(response(10));
        executor.runAll();
        assertEquals(1, read.size());
        assertEquals(1, errors.size());
    }

    @Test
    void afterCloseNothingIsQueuedAndWaitingResponsesAreDropped() {
        ResponseChecks c = checks(reader("login", r -> true));
        c.accept(response(10));
        c.close(Duration.ZERO);
        executor.runAll();
        c.accept(response(10));
        assertEquals(List.of(), read);
        assertEquals(List.of(), errors);
    }

    @Test
    void theRealThreadReadsInTheBackgroundAndEndsOnClose() throws Exception {
        CountDownLatch done = new CountDownLatch(1);
        ResponseReader r = new ResponseReader() {
            @Override
            public boolean wants(HttpResponseReceived response) {
                return true;
            }

            @Override
            public void accept(HttpResponseReceived response) {
                read.add(Thread.currentThread().getName());
                done.countDown();
            }
        };
        ResponseChecks c = new ResponseChecks(List.of(r), (m, e) -> errors.add(m), notes::add);
        c.accept(response(10));
        assertTrue(done.await(5, TimeUnit.SECONDS));
        assertEquals(List.of(ResponseChecks.THREAD), read);
        c.close(Duration.ofSeconds(1));
        for (Thread t : Thread.getAllStackTraces().keySet()) {
            if (t.getName().equals(ResponseChecks.THREAD)) {
                t.join(1000);
            }
        }
        assertFalse(Thread.getAllStackTraces().keySet().stream()
                .anyMatch(t -> t.isAlive() && t.getName().equals(ResponseChecks.THREAD)), "the thread ended");
    }

    @Test
    void aResponseNoReaderWouldReadIsSkippedQuietly() {
        ResponseChecks c = checks(reader("login", r -> true));
        c.accept(response((int) LoginWatch.MAX_BODY + 1));
        assertTrue(executor.tasks.isEmpty());
        assertEquals(List.of(), notes, "not an overload");
    }
}
