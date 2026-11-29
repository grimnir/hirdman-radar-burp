package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.ResultStore;

class AgeFiltersTest {

    static final String D = "example.com";
    static final Instant NOW = Instant.parse("2026-11-28T10:00:00Z");

    final ResultStore store = new ResultStore();
    final java.util.concurrent.atomic.AtomicReference<Instant> mutable = new java.util.concurrent.atomic.AtomicReference<>(NOW);
    final Clock moving = new Clock() {
        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return mutable.get();
        }
    };
    final ResultsTableModel model = new ResultsTableModel(store, h -> true, moving);

    void checked(String host, String breach, Instant at) {
        store.apply(D, new Check(false, host, 0, 1, 0, 0, 0, true,
                List.of(new Finding("k", "medium", "tentative", "Leak", "", "", "")),
                breach == null ? List.of() : List.of(new BreachSource("S", breach, 1))), at);
    }

    List<String> shown(ResultsFilter f) {
        model.setDomain(D);
        model.setFilter(f);
        List<String> out = new ArrayList<>();
        for (int i = 0; i < model.getRowCount(); i++) {
            out.add(model.rowAt(i).host());
        }
        return out;
    }

    @Test
    void theBreachFiltersKeepHostsWhoseLatestBreachIsWithinThePeriod() {
        checked("a-nov25.example.com", "2025-11-29", NOW);
        checked("b-oct25.example.com", "2025-10", NOW);
        checked("c-2024.example.com", "2024-06-01", NOW);
        checked("d-2022.example.com", "2022", NOW);
        checked("e-none.example.com", null, NOW);
        assertEquals(List.of("a-nov25.example.com"), shown(ResultsFilter.BREACH_12));
        assertEquals(List.of(), shown(ResultsFilter.BREACH_6));
        // 24 months back from 2026-11-28 is 2024-11-28: a year date and a month date may fall inside it.
        assertEquals(List.of("a-nov25.example.com", "b-oct25.example.com"), shown(ResultsFilter.BREACH_24));
    }

    @Test
    void theSixMonthFilterIsNarrowerThanTheTwelveMonthOne() {
        checked("a.example.com", "2026-06-15", NOW);
        checked("b.example.com", "2026-05-27", NOW);
        assertEquals(List.of("a.example.com"), shown(ResultsFilter.BREACH_6));
        assertEquals(List.of("a.example.com", "b.example.com"), shown(ResultsFilter.BREACH_12));
    }

    @Test
    void theClockMovesThePeriod() {
        checked("a.example.com", "2026-01-10", NOW);
        assertEquals(1, shown(ResultsFilter.BREACH_12).size());
        ResultsTableModel later = new ResultsTableModel(store, h -> true, Clock.fixed(NOW.plus(Duration.ofDays(400)), ZoneOffset.UTC));
        later.setDomain(D);
        later.setFilter(ResultsFilter.BREACH_12);
        assertEquals(0, later.getRowCount());
    }

    @Test
    void theAccentFollowsTheChosenPeriodAndTwelveMonthsOtherwise() {
        checked("a.example.com", "2026-06-15", NOW);
        checked("b.example.com", "2025-12-01", NOW);
        checked("c.example.com", "2024-12-01", NOW);
        checked("d.example.com", null, NOW);
        model.setDomain(D);
        assertEquals(List.of(true, true, false, false), accents());
        model.setFilter(ResultsFilter.BREACH_6);
        assertEquals(List.of(true), accents());
        model.setFilter(ResultsFilter.BREACH_24);
        assertEquals(List.of(true, true, true), accents());
        model.setFilter(ResultsFilter.ALL);
        assertEquals(List.of(true, true, false, false), accents());
    }

    private List<Boolean> accents() {
        List<Boolean> out = new ArrayList<>();
        for (int i = 0; i < model.getRowCount(); i++) {
            out.add(model.freshBreach(i));
        }
        return out;
    }

    @Test
    void theBreachCellTipSaysThatAnEmptyDateIsNotAnOldLeak() {
        checked("a.example.com", "2026-06-15", NOW);
        checked("b.example.com", null, NOW);
        model.setDomain(D);
        assertEquals("Breach sources: S 1 (2026-06-15). Newer leaks may exist: not every record is dated. Infostealer records and"
                + " some sources carry no date, so an empty date does not mean an old leak.", model.latestText(0));
        assertEquals("Infostealer records and some sources carry no date, so an empty date does not mean an old leak.",
                model.latestText(1));
    }

    @Test
    void theStaleFilterKeepsCheckedHostsLastCheckedMoreThanSevenDaysAgo() {
        checked("fresh.example.com", null, NOW.minus(Duration.ofDays(7)).plusSeconds(1));
        checked("stale.example.com", null, NOW.minus(Duration.ofDays(7)).minusSeconds(1));
        checked("old.example.com", null, NOW.minus(Duration.ofDays(60)));
        store.found(D, List.of("found.example.com"));
        assertEquals(List.of("old.example.com", "stale.example.com"), shown(ResultsFilter.STALE).stream().sorted().toList());
    }

    @Test
    void aFailedCheckIsNotStaleAndTheListFollowsTheClock() {
        store.apply(D, new Check(false, "failed.example.com", 0, 0, 0, 0, 0, false, List.of()), NOW.minus(Duration.ofDays(30)));
        assertEquals(List.of(), shown(ResultsFilter.STALE));
        checked("a.example.com", null, NOW.minus(Duration.ofDays(6)));
        model.refresh();
        assertEquals(0, model.getRowCount());
        ResultsTableModel later = new ResultsTableModel(store, h -> true, Clock.fixed(NOW.plus(Duration.ofDays(2)), ZoneOffset.UTC));
        later.setDomain(D);
        later.setFilter(ResultsFilter.STALE);
        assertEquals(1, later.getRowCount());
    }

    @Test
    void theFilterNamesAreTheOnesTheUserReads() {
        assertEquals("Breach in last 6 months", ResultsFilter.BREACH_6.toString());
        assertEquals("Breach in last 12 months", ResultsFilter.BREACH_12.toString());
        assertEquals("Breach in last 24 months", ResultsFilter.BREACH_24.toString());
        assertEquals("Checked more than 7 days ago", ResultsFilter.STALE.toString());
        assertTrue(model.hosts().isEmpty());
    }

    @Test
    void theAccentIsRedrawnWhenOnlyItsPeriodChanges() {
        // The same row shows under 12 and 24 months, so the rows do not change but the accent does.
        checked("a.example.com", "2026-06-15", NOW);
        model.setDomain(D);
        model.setFilter(ResultsFilter.BREACH_12);
        AtomicInteger fired = new AtomicInteger();
        model.addTableModelListener(e -> fired.incrementAndGet());
        model.setFilter(ResultsFilter.BREACH_24);
        assertEquals(1, fired.get());
        model.refresh();
        assertEquals(1, fired.get(), "nothing changed since");
    }

    @Test
    void theAccentIsRedrawnWhenTheDayMovesItsCutoff() {
        checked("a.example.com", "2025-11-30", NOW);
        model.setDomain(D);
        assertTrue(model.freshBreach(0));
        clockAt(NOW.plus(Duration.ofDays(5)));
        AtomicInteger fired = new AtomicInteger();
        model.addTableModelListener(e -> fired.incrementAndGet());
        model.refresh();
        assertEquals(1, fired.get());
        assertFalse(model.freshBreach(0));
    }

    private void clockAt(Instant at) {
        mutable.set(at);
    }
}
