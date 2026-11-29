package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.DomainHistory.Entry;

class DomainHistoryTest {

    static final Instant T = Instant.parse("2026-11-01T10:00:00Z");

    static Entry entry(int day, long stealer) {
        return new Entry(T.plusSeconds(day * 86400L), 10, 3, 1, stealer, 2, 1, 40);
    }

    static HostResult row(String host, int stealer, int work, int personal, long db, String severity) {
        List<Finding> findings = severity == null ? List.of()
                : List.of(new Finding("stealer", severity, "firm", "Infostealer records linked to host", null, null, null));
        return new HostResult(host, "example.com", HostStatus.CHECKED, stealer, work, personal, db, findings, T);
    }

    @Test
    void anEntryCountsTheCheckedRows() {
        List<HostResult> rows = List.of(row("a.example.com", 4, 1, 2, 10, "high"), row("b.example.com", 0, 0, 3, 5, "medium"),
                row("c.example.com", 0, 0, 0, 0, null),
                new HostResult("d.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null));
        Entry e = DomainHistory.entryOf(rows, T);
        assertEquals(new Entry(T, 3, 2, 1, 4, 1, 5, 15), e);
    }

    @Test
    void aCheckedWholeDomainRowGivesTheDomainsRealDbTotal() {
        HostResult root = new HostResult("example.com", "example.com", HostStatus.CHECKED, 0, 0, 0, 11850, List.of(), T,
                List.of(), null, false, null, true);
        Entry e = DomainHistory.entryOf(List.of(root, row("a.example.com", 1, 0, 0, 7, null)), T);
        assertEquals(11850, e.dbRecords());
        HostResult notChecked = new HostResult("example.com", "example.com", HostStatus.NOT_CHECKED, 0, 0, 0, 0, List.of(), T,
                List.of(), null, false, null, true);
        assertEquals(7, DomainHistory.entryOf(List.of(notChecked, row("a.example.com", 1, 0, 0, 7, null)), T).dbRecords());
    }

    @Test
    void anEntryWithNewNumbersIsAppended() {
        DomainHistory h = DomainHistory.EMPTY.with(entry(0, 4)).with(entry(1, 9));
        assertEquals(List.of(entry(0, 4), entry(1, 9)), h.entries());
    }

    @Test
    void sameNumbersOnlyMoveTheLastDate() {
        DomainHistory h = DomainHistory.EMPTY.with(entry(0, 4)).with(entry(1, 9)).with(entry(5, 9));
        assertEquals(List.of(entry(0, 4), entry(5, 9)), h.entries());
    }

    @Test
    void onlyTheLastTwentyAreKept() {
        DomainHistory h = DomainHistory.EMPTY;
        for (int i = 0; i < 30; i++) {
            h = h.with(entry(i, i));
        }
        assertEquals(20, h.entries().size());
        assertEquals(entry(10, 10), h.entries().get(0));
        assertEquals(entry(29, 29), h.entries().get(19));
    }

    @Test
    void theTrendNamesTheValuesWithArrows() {
        DomainHistory h = DomainHistory.EMPTY.with(entry(0, 4)).with(entry(40, 9)).with(entry(80, 12));
        String t = h.trend();
        assertTrue(t.contains("Infostealer 4 → 9 → 12"), t);
        assertTrue(t.startsWith("Trend over 3 checks, 2026-11-01 to 2027-01-20 (UTC): "), t);
        assertTrue(t.contains("Work 2 → 2 → 2"), t);
    }

    @Test
    void oneCheckHasNoTrend() {
        assertEquals("", DomainHistory.EMPTY.trend());
        assertEquals("", DomainHistory.EMPTY.with(entry(0, 4)).trend());
    }

    @Test
    void theTrendShowsAtMostTheLastSixChecks() {
        DomainHistory h = DomainHistory.EMPTY;
        for (int i = 0; i < 10; i++) {
            h = h.with(entry(i, i));
        }
        String t = h.trend();
        assertTrue(t.contains("Infostealer 4 → 5 → 6 → 7 → 8 → 9"), t);
        assertTrue(t.startsWith("Trend over the last 6 of 10 checks"), t);
    }

    @Test
    void anOlderHistoryComesBeforeTheNewerOne() {
        DomainHistory older = DomainHistory.EMPTY.with(entry(0, 1)).with(entry(1, 2));
        DomainHistory newer = DomainHistory.EMPTY.with(entry(2, 3));
        assertEquals(List.of(entry(0, 1), entry(1, 2), entry(2, 3)), older.then(newer).entries());
    }
}
