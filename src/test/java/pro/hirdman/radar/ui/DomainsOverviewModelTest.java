package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.DomainCard;
import pro.hirdman.radar.model.ResultStore;

class DomainsOverviewModelTest {

    static final Instant T1 = Instant.parse("2026-11-17T10:00:00Z");
    static final Instant T2 = Instant.parse("2026-11-18T11:30:00Z");

    final ResultStore store = new ResultStore();
    final DomainsOverviewModel model = new DomainsOverviewModel(store);

    static Finding finding(String severity) {
        return new Finding("stealer", severity, "tentative", "Leak " + severity, "", "", "");
    }

    void checked(String domain, String host, int stealer, Instant at, String severity) {
        List<Finding> f = severity == null ? List.of() : List.of(finding(severity));
        store.apply(domain, new Check(false, host, 0, 0, 0, 0, stealer, true, f), at);
    }

    @Test
    void columnsAreTheSpecOnes() {
        List<String> names = new ArrayList<>();
        for (int i = 0; i < model.getColumnCount(); i++) {
            names.add(model.getColumnName(i));
        }
        assertEquals(List.of("Domain", "Hosts", "With leaks", "High", "Infostealer", "Not checked", "Last check", "Domain risk"),
                names);
    }

    @Test
    void aDomainRowCountsItsHosts() {
        checked("example.com", "a.example.com", 5, T1, "high");
        checked("example.com", "b.example.com", 7, T2, "medium");
        checked("example.com", "c.example.com", 0, T1, null);
        store.found("example.com", List.of("d.example.com"));
        store.apply("example.com", new Check(false, "e.example.com", 0, 0, 0, 0, 0, false, List.of()), T1);
        store.card("example.com", new DomainCard(10L, 5L, "high", 6, 4));
        model.refresh();
        assertEquals(1, model.getRowCount());
        assertEquals("example.com", model.getValueAt(0, DomainsOverviewModel.DOMAIN));
        assertEquals(5, model.getValueAt(0, DomainsOverviewModel.HOSTS));
        assertEquals(2, model.getValueAt(0, DomainsOverviewModel.LEAKS));
        assertEquals(1, model.getValueAt(0, DomainsOverviewModel.HIGH));
        assertEquals(12L, model.getValueAt(0, DomainsOverviewModel.STEALER));
        assertEquals(2, model.getValueAt(0, DomainsOverviewModel.UNCHECKED), "found and failed hosts are not checked");
        assertEquals("2026-11-18 11:30", model.getValueAt(0, DomainsOverviewModel.LAST));
        assertEquals("High", model.getValueAt(0, DomainsOverviewModel.RISK));
    }

    @Test
    void aDomainWithoutACheckOrACardHasBlanks() {
        store.found("example.net", List.of("a.example.net"));
        model.refresh();
        assertEquals("", model.getValueAt(0, DomainsOverviewModel.LAST));
        assertEquals("", model.getValueAt(0, DomainsOverviewModel.RISK));
        assertEquals(0L, model.getValueAt(0, DomainsOverviewModel.STEALER));
    }

    @Test
    void domainsAreOrderedByHighThenLeaksThenName() {
        checked("b.example.org", "x.b.example.org", 1, T1, "high");
        checked("a.example.org", "x.a.example.org", 1, T1, "high");
        checked("c.example.org", "x.c.example.org", 1, T1, "high");
        checked("c.example.org", "y.c.example.org", 1, T1, "high");
        checked("d.example.org", "x.d.example.org", 1, T1, "medium");
        checked("d.example.org", "y.d.example.org", 1, T1, "medium");
        checked("e.example.org", "x.e.example.org", 0, T1, null);
        model.refresh();
        List<String> order = new ArrayList<>();
        for (int i = 0; i < model.getRowCount(); i++) {
            order.add(model.domainAt(i));
        }
        assertEquals(List.of("c.example.org", "a.example.org", "b.example.org", "d.example.org", "e.example.org"), order);
    }

    @Test
    void theSyntheticEntryIsNotInTheStore() {
        checked("example.com", "a.example.com", 1, T1, "high");
        model.refresh();
        assertFalse(store.domains().contains(DomainsOverviewModel.ALL));
        assertEquals("All domains", DomainsOverviewModel.ALL);
        assertEquals(List.of("example.com"), store.domains());
    }

    @Test
    void theSummaryJoinsTheDomainSummariesInTheOrderOfTheTable() {
        checked("a.example.org", "x.a.example.org", 1, T1, "medium");
        checked("b.example.org", "x.b.example.org", 1, T1, "high");
        model.refresh();
        String text = model.summary(null, T2);
        assertTrue(text.startsWith("# Hirdman Radar: all domains\n\n## Hirdman Radar: b.example.org"), text);
        assertTrue(text.indexOf("## Hirdman Radar: b.example.org") < text.indexOf("## Hirdman Radar: a.example.org"), text);
        assertEquals(1, text.split("# Hirdman Radar: all domains", -1).length - 1);
        assertEquals("", new DomainsOverviewModel(new ResultStore()).summary(null, T2));
    }

    @Test
    void refreshingTellsTheTableOnlyWhenARowChanged() {
        checked("example.com", "a.example.com", 1, T1, "high");
        model.refresh();
        int[] fired = {0};
        model.addTableModelListener(e -> fired[0]++);
        model.refresh();
        assertEquals(0, fired[0]);
        checked("example.com", "b.example.com", 1, T1, "high");
        model.refresh();
        assertEquals(1, fired[0]);
    }
}
