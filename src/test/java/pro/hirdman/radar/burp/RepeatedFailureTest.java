package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class RepeatedFailureTest {

    final List<String> lines = new ArrayList<>();
    final List<Throwable> causes = new ArrayList<>();
    final AtomicLong now = new AtomicLong(1_000);
    final RepeatedFailure failure = new RepeatedFailure("Hirdman Radar: results could not be saved",
            "Hirdman Radar: results are saved again", lines::add, (m, e) -> {
                lines.add(m);
                causes.add(e);
            }, now::get);

    void minutes(long m) {
        now.addAndGet(Duration.ofMinutes(m).toNanos());
    }

    @Test
    void theFirstFailureIsLoggedWithItsStack() {
        IllegalStateException e = new IllegalStateException("disk full");
        assertTrue(failure.failed(e), "the state changed");
        assertEquals(List.of("Hirdman Radar: results could not be saved"), lines);
        assertSame(e, causes.get(0));
        assertTrue(failure.failing());
    }

    @Test
    void whileItLastsOneLineEveryTenMinutes() {
        failure.failed(new IllegalStateException("1"));
        for (int i = 0; i < 19; i++) {
            minutes(1);
            assertFalse(failure.failed(new IllegalStateException("again")));
        }
        // 20 failures in 19 minutes: the first with its stack, one line at 10 minutes, none at 19.
        assertEquals(List.of("Hirdman Radar: results could not be saved",
                "Hirdman Radar: results could not be saved, still failing, 11 times"), lines);
        minutes(1);
        failure.failed(new IllegalStateException("again"));
        assertEquals("Hirdman Radar: results could not be saved, still failing, 21 times", lines.get(2));
        assertEquals(1, causes.size(), "only the first carries a stack");
    }

    @Test
    void aRecoveryIsOneLineAndTheNextFailureStartsAfresh() {
        assertFalse(failure.worked(), "nothing to recover from");
        assertEquals(List.of(), lines);
        failure.failed(new IllegalStateException("1"));
        minutes(1);
        failure.failed(new IllegalStateException("2"));
        assertTrue(failure.worked());
        assertFalse(failure.worked());
        assertFalse(failure.failing());
        assertEquals(List.of("Hirdman Radar: results could not be saved", "Hirdman Radar: results are saved again"), lines);
        failure.failed(new IllegalStateException("3"));
        assertEquals(2, causes.size(), "a new run of failures shows its stack again");
    }
}
