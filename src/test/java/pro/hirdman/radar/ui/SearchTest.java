package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.ResultStore;

class SearchTest {

    static final String D = "example.com";

    final ResultStore store = new ResultStore();
    final ResultsTableModel model = new ResultsTableModel(store, h -> !h.startsWith("out"));

    void checked(String host, int stealer, int work) {
        store.apply(D, new Check(false, host, work, 0, 0, 0, stealer, true,
                stealer + work > 0 ? List.of(new Finding("k", "high", "tentative", "Leak", "", "", "")) : List.of()), Instant.EPOCH);
    }

    List<String> hosts() {
        return model.hosts();
    }

    @Test
    void theQueryNarrowsTheRowsTogetherWithTheFilter() {
        checked("vpn.example.com", 5, 0);
        checked("vpn-old.example.com", 0, 0);
        checked("mail.example.com", 5, 0);
        checked("out-vpn.example.com", 9, 9);
        model.setDomain(D);
        assertEquals(4, model.getRowCount());
        model.setQuery(RowQuery.parse("vpn"));
        assertEquals(List.of("vpn.example.com", "vpn-old.example.com", "out-vpn.example.com"), hosts());
        model.setFilter(ResultsFilter.WITH_LEAKS);
        assertEquals(List.of("vpn.example.com", "out-vpn.example.com"), hosts());
        model.setQuery(RowQuery.parse("vpn scope:out stealer>=9"));
        assertEquals(List.of("out-vpn.example.com"), hosts());
        model.setQuery(RowQuery.NONE);
        assertEquals(3, model.getRowCount());
        model.setFilter(ResultsFilter.ALL);
        assertEquals(4, model.getRowCount());
    }

    @Test
    void aQueryThatDoesNotParseLeavesTheRowsAlone() {
        checked("vpn.example.com", 5, 0);
        checked("mail.example.com", 0, 0);
        model.setDomain(D);
        model.setQuery(RowQuery.parse("mail"));
        assertEquals(List.of("mail.example.com"), hosts());
        RowQuery bad = RowQuery.parse("mail nonsense:1");
        model.setQuery(bad);
        assertEquals(2, model.getRowCount());
        assertEquals(bad, model.query());
    }

    @Test
    void theSearchFollowsNewResults() {
        checked("vpn.example.com", 5, 0);
        model.setDomain(D);
        model.setQuery(RowQuery.parse("stealer>0"));
        assertEquals(1, model.getRowCount());
        checked("sso.example.com", 2, 0);
        model.refresh();
        assertEquals(2, model.getRowCount());
        checked("sso.example.com", 0, 0);
        model.refresh();
        assertEquals(List.of("vpn.example.com"), hosts());
    }

    @Test
    void aSameQueryDoesNotRedrawTheTable() {
        checked("vpn.example.com", 5, 0);
        model.setDomain(D);
        model.setQuery(RowQuery.parse("vpn"));
        AtomicInteger fired = new AtomicInteger();
        model.addTableModelListener(e -> fired.incrementAndGet());
        model.setQuery(RowQuery.parse("vpn"));
        model.refresh();
        assertEquals(0, fired.get());
        model.setQuery(RowQuery.parse("mail"));
        assertTrue(fired.get() > 0);
    }
}
