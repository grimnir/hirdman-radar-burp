package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.proxy.ProxyHistoryFilter;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.ResultStore;

class HistoryMarksTest {

    /** Annotations Burp mutates in place. */
    static final class Mutable {
        String notes;
        HighlightColor color;

        Mutable(String notes, HighlightColor color) {
            this.notes = notes;
            this.color = color;
        }

        Annotations fake() {
            return Fakes.fake(Annotations.class, (m, a) -> switch (m) {
                case "notes" -> notes;
                case "hasNotes" -> notes != null && !notes.isEmpty();
                case "highlightColor" -> color;
                case "hasHighlightColor" -> color != null && color != HighlightColor.NONE;
                case "setNotes" -> {
                    notes = (String) a[0];
                    yield null;
                }
                case "setHighlightColor" -> {
                    color = (HighlightColor) a[0];
                    yield null;
                }
                default -> Fakes.DEFAULT;
            });
        }
    }

    final ResultStore store = new ResultStore();
    final AtomicBoolean enabled = new AtomicBoolean(true);
    final List<ProxyHistoryFilter> walks = new ArrayList<>();
    final List<ProxyHttpRequestResponse> items = new ArrayList<>();
    final List<String> errors = new CopyOnWriteArrayList<>();
    final List<Throwable> failures = new CopyOnWriteArrayList<>();
    final List<Boolean> kept = new ArrayList<>();
    ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();
    final java.util.concurrent.atomic.AtomicLong nanos = new java.util.concurrent.atomic.AtomicLong(1_000);
    long walkMillis;
    HistoryMarks marks = new HistoryMarks(f -> {
        walks.add(f);
        nanos.addAndGet(java.time.Duration.ofMillis(walkMillis).toNanos());
        items.forEach(i -> kept.add(f.matches(i)));
    }, store, enabled::get, Runnable::run, timer, (m, e) -> errors.add(m), nanos::get);

    @AfterEach
    void stop() {
        marks.close();
        timer.shutdownNow();
    }

    void checked(String host, String severity, int stealer) {
        Check check = new Check(false, host, 0, 0, 0, 0, stealer, true,
                severity == null ? List.of() : List.of(new Finding("k", severity, "tentative", "n", "d", "b", "r")));
        store.apply("example.com", check, Instant.EPOCH);
        marks.offer(store.host(host).orElseThrow());
    }

    static ProxyHttpRequestResponse item(String host, Mutable m) {
        return fake(ProxyHttpRequestResponse.class, Map.of("httpService", fake(HttpService.class, Map.of("host", host)),
                "annotations", m.fake()));
    }

    @Test
    void oneWalkMarksTheQueuedHostsAndKeepsNothing() {
        checked("vpn.example.com", "high", 2);
        checked("mail.example.com", "medium", 0);
        Mutable vpn = new Mutable("", HighlightColor.NONE);
        Mutable mail = new Mutable("mine", HighlightColor.NONE);
        Mutable other = new Mutable("", HighlightColor.NONE);
        items.addAll(List.of(item("VPN.example.com", vpn), item("mail.example.com", mail), item("www.example.org", other)));
        marks.tick();
        assertEquals(1, walks.size());
        assertEquals(List.of(false, false, false), kept, "the filter returns false, so Burp builds no list");
        assertEquals("Hirdman Radar: High risk, 2 infostealer records", vpn.notes);
        assertEquals(HighlightColor.RED, vpn.color);
        assertEquals("mine; Hirdman Radar: Medium risk", mail.notes);
        assertEquals(HighlightColor.ORANGE, mail.color);
        assertEquals("", other.notes);
        assertEquals(HighlightColor.NONE, other.color);
    }

    @Test
    void theUsersColourStaysAndANoteIsAddedOnce() {
        checked("vpn.example.com", "high", 2);
        Mutable had = new Mutable("Hirdman Radar: High risk, 2 infostealer records", HighlightColor.NONE);
        Mutable green = new Mutable("x", HighlightColor.GREEN);
        items.addAll(List.of(item("vpn.example.com", had), item("vpn.example.com", green)));
        marks.tick();
        assertEquals("Hirdman Radar: High risk, 2 infostealer records", had.notes);
        assertEquals(HighlightColor.NONE, had.color);
        assertEquals("x; Hirdman Radar: High risk, 2 infostealer records", green.notes);
        assertEquals(HighlightColor.GREEN, green.color);
    }

    @Test
    void nothingQueuedMeansNoWalk() {
        marks.tick();
        checked("low.example.com", "low", 0);
        checked("clean.example.com", null, 0);
        marks.tick();
        assertTrue(walks.isEmpty());
    }

    @Test
    void aBatchIsWalkedOnceAndNotAgain() {
        checked("vpn.example.com", "high", 2);
        marks.tick();
        marks.tick();
        assertEquals(1, walks.size());
    }

    @Test
    void hostsCheckedWhileTheSettingIsOffAreNotCollected() {
        enabled.set(false);
        checked("vpn.example.com", "high", 2);
        enabled.set(true);
        marks.tick();
        assertTrue(walks.isEmpty());
    }

    @Test
    void turnedOffBeforeTheWalkDropsTheBatch() {
        checked("vpn.example.com", "high", 2);
        enabled.set(false);
        marks.tick();
        enabled.set(true);
        marks.tick();
        assertTrue(walks.isEmpty());
    }

    @Test
    void aHostWhoseRiskFellIsLeftAlone() {
        checked("vpn.example.com", "high", 2);
        store.apply("example.com", new Check(false, "vpn.example.com", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        Mutable m = new Mutable("", HighlightColor.NONE);
        items.add(item("vpn.example.com", m));
        marks.tick();
        assertEquals("", m.notes);
    }

    @Test
    void anItemThatCannotBeReadIsSkippedAndLoggedOnce() {
        checked("vpn.example.com", "high", 2);
        checked("mail.example.com", "high", 2);
        ProxyHttpRequestResponse broken = fake(ProxyHttpRequestResponse.class, (m, a) -> {
            throw new IllegalStateException("broken " + m);
        });
        Mutable ok = new Mutable("", HighlightColor.NONE);
        items.addAll(List.of(broken, broken, item("vpn.example.com", ok)));
        marks.tick();
        assertEquals("Hirdman Radar: Proxy history marks skipped an item", errors.get(0));
        assertEquals(1, errors.size());
        assertEquals("Hirdman Radar: High risk, 2 infostealer records", ok.notes);
    }

    @Test
    void theTimerTicksEvery30SecondsUntilClosed() {
        assertFalse(marks.running());
        marks.start();
        assertTrue(marks.running());
        marks.close();
        assertFalse(marks.running());
        checked("vpn.example.com", "high", 2);
        marks.start();
        assertFalse(marks.running(), "closed for good");
    }

    @Test
    void aClosedCopyCollectsNothing() {
        marks.close();
        checked("vpn.example.com", "high", 2);
        marks.tick();
        assertTrue(walks.isEmpty());
    }

    @Test
    void aSlowWalkMakesTheNextOneWaitFiveMinutes() {
        walkMillis = 301;
        checked("vpn.example.com", "high", 2);
        marks.tick();
        checked("mail.example.com", "high", 2);
        nanos.addAndGet(java.time.Duration.ofSeconds(31).toNanos());
        marks.tick();
        assertEquals(1, walks.size(), "30 s is too soon after a slow walk");
        nanos.addAndGet(java.time.Duration.ofMinutes(5).toNanos());
        marks.tick();
        assertEquals(2, walks.size());
    }

    @Test
    void aFastWalkIsFollowedAfter30Seconds() {
        checked("vpn.example.com", "high", 2);
        marks.tick();
        checked("mail.example.com", "high", 2);
        marks.tick();
        assertEquals(1, walks.size());
        nanos.addAndGet(java.time.Duration.ofSeconds(31).toNanos());
        marks.tick();
        assertEquals(2, walks.size());
    }

    @Test
    void aClosedMarkerStopsAWalkInProgress() {
        checked("vpn.example.com", "high", 2);
        Mutable first = new Mutable("", HighlightColor.NONE);
        Mutable later = new Mutable("", HighlightColor.NONE);
        // The unload comes while the filter is going through the items.
        ProxyHttpRequestResponse closing = fake(ProxyHttpRequestResponse.class, (m, a) -> {
            if (m.equals("httpService")) {
                marks.close();
                return fake(HttpService.class, Map.of("host", "vpn.example.com"));
            }
            return m.equals("annotations") ? first.fake() : Fakes.DEFAULT;
        });
        items.addAll(List.of(closing, item("vpn.example.com", later)));
        marks.tick();
        assertEquals(1, walks.size());
        assertEquals("", later.notes, "items after the unload are left alone");
    }

    @Test
    void aNegativeClockDoesNotBlockTheFirstWalk() {
        nanos.set(-5_000_000_000_000L);
        checked("vpn.example.com", "high", 2);
        marks.tick();
        assertEquals(1, walks.size());
    }

    @Test
    void aFastWalkRepeatsOnTheNextTick() {
        checked("vpn.example.com", "high", 2);
        marks.tick();
        checked("mail.example.com", "high", 2);
        nanos.addAndGet(HistoryMarks.PERIOD.toNanos());
        marks.tick();
        assertEquals(2, walks.size(), "every 30 s, not every 60 s");
    }

    @Test
    void aRecheckThatGivesTheSameMarkWalksNoMoreButAChangedMarkDoes() {
        checked("vpn.example.com", "high", 2);
        marks.tick();
        assertEquals(1, walks.size());
        nanos.addAndGet(HistoryMarks.SLOW_PERIOD.toNanos());
        // Items logged since the walk got their mark from the Proxy as they came.
        checked("vpn.example.com", "high", 2);
        marks.tick();
        assertEquals(1, walks.size(), "the same note and colour: nothing to walk for");
        checked("vpn.example.com", "high", 5);
        marks.tick();
        assertEquals(2, walks.size(), "a new count changes the note");
    }

    @Test
    void afterTheSettingWasOffTheNextCheckWalksAgain() {
        checked("vpn.example.com", "high", 2);
        marks.tick();
        nanos.addAndGet(HistoryMarks.SLOW_PERIOD.toNanos());
        enabled.set(false);
        marks.tick();
        enabled.set(true);
        checked("vpn.example.com", "high", 2);
        marks.tick();
        assertEquals(2, walks.size(), "items logged while it was off have no mark yet");
    }

    @Test
    void aHostThatDroppedBelowMediumIsWalkedAgainWhenItComesBack() {
        checked("vpn.example.com", "high", 2);
        marks.tick();
        nanos.addAndGet(HistoryMarks.SLOW_PERIOD.toNanos());
        checked("vpn.example.com", null, 0);
        checked("vpn.example.com", "high", 2);
        marks.tick();
        assertEquals(2, walks.size(), "items logged while it was low have no mark");
    }

    @Test
    void aCheckWhileTheSettingIsOffForgetsTheWalks() {
        checked("vpn.example.com", "high", 2);
        marks.tick();
        nanos.addAndGet(HistoryMarks.SLOW_PERIOD.toNanos());
        enabled.set(false);
        checked("vpn.example.com", "high", 2);
        enabled.set(true);
        checked("vpn.example.com", "high", 2);
        marks.tick();
        assertEquals(2, walks.size());
    }
}
