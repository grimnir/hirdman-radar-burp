package pro.hirdman.radar.jobs;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class JobTest {

    @Test
    void anUpdateThatChangesNothingTellsNoOne() {
        AtomicInteger changes = new AtomicInteger();
        Job j = new Job(JobKind.FIND_AND_CHECK, "example.com", List.of(), false, false, x -> changes.incrementAndGet());
        j.update(JobState.RUNNING, "Checking 1 of 3");
        j.update(JobState.RUNNING, "Checking 1 of 3");
        assertEquals(1, changes.get());
        j.update(JobState.RUNNING, "Checking 2 of 3");
        j.update(JobState.DONE, "Checking 2 of 3");
        assertEquals(3, changes.get());
    }

    static final java.time.Duration SHORT_CHECK = java.time.Duration.ofMillis(10);

    @Test
    void aPauseEndsWhenTheWallClockPassesItsEnd() throws Exception {
        // The monotonic clock stands still while the machine sleeps; the wall clock goes on.
        Job j = new Job(JobKind.CHECK_HOSTS, null, List.of("a.example.com"), false, false, x -> { });
        TestClock clock = new TestClock(java.time.Instant.parse("2026-11-26T10:00:00Z"), java.time.ZoneOffset.UTC);
        Thread t = new Thread(() -> {
            try {
                j.pause(java.time.Duration.ofHours(1), clock, () -> 0L, SHORT_CHECK);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        t.start();
        t.join(200);
        assertEquals(true, t.isAlive(), "waits while neither clock has passed the end");
        clock.advance(java.time.Duration.ofMinutes(59));
        t.join(200);
        assertEquals(true, t.isAlive());
        clock.advance(java.time.Duration.ofMinutes(2));
        t.join(2000);
        assertEquals(false, t.isAlive(), "ends once the wall clock passed the end");
    }

    @Test
    void aPauseEndsWhenTheMonotonicClockPassesItsEnd() throws Exception {
        // A wall clock set back must not make the wait longer.
        Job j = new Job(JobKind.CHECK_HOSTS, null, List.of("a.example.com"), false, false, x -> { });
        TestClock clock = new TestClock(java.time.Instant.parse("2026-11-26T10:00:00Z"), java.time.ZoneOffset.UTC);
        long t = System.nanoTime();
        j.pause(java.time.Duration.ofMillis(100), clock, System::nanoTime, SHORT_CHECK);
        long took = System.nanoTime() - t;
        assertEquals(true, took >= java.time.Duration.ofMillis(100).toNanos() && took < java.time.Duration.ofSeconds(2).toNanos(),
                String.valueOf(took));
    }
}
