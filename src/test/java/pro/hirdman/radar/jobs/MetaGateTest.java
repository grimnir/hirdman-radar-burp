package pro.hirdman.radar.jobs;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.Meta;

class MetaGateTest {

    static final URI PROD = URI.create("https://scan.hirdman.pro");
    static final URI LOCAL = URI.create("http://localhost:8090");

    @Test
    void firstJobNeedsMeta() {
        MetaGate g = new MetaGate();
        assertTrue(g.needsCheck(PROD));
        assertEquals(Optional.empty(), g.last());
    }

    @Test
    void sameServerSkipsMeta() {
        MetaGate g = new MetaGate();
        g.passed(PROD, FakeRadar.META);
        assertFalse(g.needsCheck(PROD));
        assertEquals(Optional.of(FakeRadar.META), g.last());
    }

    @Test
    void changedServerNeedsMetaAgain() {
        MetaGate g = new MetaGate();
        g.passed(PROD, FakeRadar.META);
        assertTrue(g.needsCheck(LOCAL));
    }

    @Test
    void theAnswerIsGivenOnlyForItsOwnServer() {
        // A job must not take the limits of a server the user switched to meanwhile.
        MetaGate g = new MetaGate();
        g.passed(LOCAL, FakeRadar.META);
        assertEquals(Optional.empty(), g.lastFor(PROD));
        assertEquals(Optional.of(FakeRadar.META), g.lastFor(LOCAL));
    }

    @Test
    void listenersHearNewMeta() {
        MetaGate g = new MetaGate();
        AtomicInteger calls = new AtomicInteger();
        g.addListener(m -> calls.incrementAndGet());
        g.passed(PROD, new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300), null));
        assertEquals(1, calls.get());
    }

    @Test
    void anAnswerOlderThanAnHourIsAskedAgain() {
        // The server may lower its limits during a session; a job then asks /meta again.
        TestClock clock = new TestClock(java.time.Instant.parse("2026-11-26T10:00:00Z"), java.time.ZoneOffset.UTC);
        MetaGate g = new MetaGate(clock);
        g.passed(PROD, FakeRadar.META);
        clock.advance(java.time.Duration.ofMinutes(59));
        assertEquals(Optional.of(FakeRadar.META), g.fresh(PROD));
        assertFalse(g.needsCheck(PROD));
        clock.advance(java.time.Duration.ofMinutes(1));
        assertEquals(Optional.empty(), g.fresh(PROD));
        assertTrue(g.needsCheck(PROD));
        assertEquals(Optional.of(FakeRadar.META), g.lastFor(PROD), "the last answer is still known");
        g.passed(PROD, FakeRadar.META);
        assertEquals(Optional.of(FakeRadar.META), g.fresh(PROD));
    }

    @Test
    void aClockSetBackMakesTheAnswerOld() {
        TestClock clock = new TestClock(java.time.Instant.parse("2026-11-26T10:00:00Z"), java.time.ZoneOffset.UTC);
        MetaGate g = new MetaGate(clock);
        g.passed(PROD, FakeRadar.META);
        clock.advance(java.time.Duration.ofMinutes(-5));
        assertEquals(Optional.empty(), g.fresh(PROD));
    }

    @Test
    void aFreshAnswerIsOnlyForItsOwnServer() {
        MetaGate g = new MetaGate();
        g.passed(LOCAL, FakeRadar.META);
        assertEquals(Optional.empty(), g.fresh(PROD));
    }
}
