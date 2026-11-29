package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.LoginPage.Kind;
import pro.hirdman.radar.model.ResultStore;

class StartHereTest {

    static final String D = "example.com";
    static final Instant NOW = Instant.parse("2026-11-28T10:00:00Z");

    final ResultStore store = new ResultStore();
    Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    static Finding finding(String severity) {
        return new Finding("stealer", severity, "tentative", "Leak " + severity, "", "", "");
    }

    void checked(String host, int stealer, int work, int personal, String breach, Finding... findings) {
        store.apply(D, new Check(false, host, work, personal, 0, 0, stealer, true, List.of(findings),
                breach == null ? List.of() : List.of(new BreachSource("S", breach, 1))), NOW);
    }

    ResultsTableModel model(Predicate<String> inScope) {
        ResultsTableModel m = new ResultsTableModel(store, inScope, clock);
        m.setDomain(D);
        return m;
    }

    static List<String> hosts(ResultsTableModel m) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < m.getRowCount(); i++) {
            out.add(m.rowAt(i).host());
        }
        return out;
    }

    static String start(ResultsTableModel m, String host) {
        return (String) m.getValueAt(hosts(m).indexOf(host), ResultsTableModel.START);
    }

    @Test
    void theColumnIsNamedStartHereAndSitsBesideHost() {
        ResultsTableModel m = model(h -> true);
        assertEquals("Start here", m.getColumnName(ResultsTableModel.START));
        assertEquals(1, ResultsTableModel.START);
        assertEquals(String.class, m.getColumnClass(ResultsTableModel.START));
    }

    @Test
    void rowsAreOrderedByBandThenRiskThenHost() {
        checked("clean.example.com", 0, 0, 0, null);
        checked("p3-medium.example.com", 0, 0, 2, null, finding("medium"));
        checked("p3-high.example.com", 0, 0, 1, null, finding("high"));
        checked("vpn.example.com", 12, 1, 0, null, finding("high"));
        checked("a-p3-high.example.com", 0, 1, 0, null, finding("high"));
        store.noteLogin("vpn.example.com", new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"));
        ResultsTableModel m = model(h -> true);
        assertEquals(List.of("vpn.example.com", "a-p3-high.example.com", "p3-high.example.com", "p3-medium.example.com",
                "clean.example.com"), hosts(m));
        assertEquals("P1", start(m, "vpn.example.com"));
        assertEquals("P3", start(m, "a-p3-high.example.com"));
        assertEquals("P4", start(m, "clean.example.com"));
    }

    @Test
    void aStrongHostOutOfScopeSortsAfterTheHostsInScopeAndKeepsItsBand() {
        checked("vpn.example.com", 12, 5, 0, null, finding("high"));
        store.noteLogin("vpn.example.com", new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"));
        checked("quiet.example.com", 0, 0, 0, null);
        ResultsTableModel m = model(h -> !h.startsWith("vpn"));
        assertEquals(List.of("quiet.example.com", "vpn.example.com"), hosts(m));
        assertEquals("P1", start(m, "vpn.example.com"));
        assertEquals("out", m.getValueAt(1, ResultsTableModel.SCOPE));
    }

    @Test
    void serverPriorityThreeAddsTwoPoints() {
        store.found(D, List.of("remote.example.com", "blog.example.com"), Map.of("remote.example.com", 3, "blog.example.com", 2));
        checked("remote.example.com", 0, 1, 0, null, finding("high"));
        checked("blog.example.com", 0, 1, 0, null, finding("high"));
        ResultsTableModel m = model(h -> true);
        // Work 2 + priority 2 = P2, Work 2 alone = P3.
        assertEquals("P2", start(m, "remote.example.com"));
        assertEquals("P3", start(m, "blog.example.com"));
    }

    @Test
    void aBreachWithinTwelveMonthsAddsAPointByTheClock() {
        checked("fresh.example.com", 0, 0, 1, "2026-01", finding("medium"));
        checked("old.example.com", 0, 0, 1, "2020-01", finding("medium"));
        ResultsTableModel m = model(h -> true);
        // Host logins 1 + recent 1 = 2 points: still P3, so look at the reasons.
        assertTrue(m.startText(hosts(m).indexOf("fresh.example.com")).contains("breach in the last 12 months"));
        assertEquals(-1, m.startText(hosts(m).indexOf("old.example.com")).indexOf("breach in the last"));
        clock = Clock.fixed(Instant.parse("2028-06-01T00:00:00Z"), ZoneOffset.UTC);
        ResultsTableModel later = model(h -> true);
        assertEquals(-1, later.startText(hosts(later).indexOf("fresh.example.com")).indexOf("breach in the last"));
    }

    @Test
    void theTooltipListsTheReasonsAndNamesAnOutOfScopeHost() {
        checked("vpn.example.com", 12, 1, 0, null, finding("high"));
        store.noteLogin("vpn.example.com", new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"));
        ResultsTableModel m = model(h -> true);
        assertEquals("P1: login page seen: FortiGate SSL VPN, 12 infostealer records, 1 work email record", m.startText(0));
        ResultsTableModel out = model(h -> false);
        assertEquals("P1: login page seen: FortiGate SSL VPN, 12 infostealer records, 1 work email record. Out of Burp's scope, so listed after the"
                + " hosts in scope.", out.startText(0));
    }

    @Test
    void aHostWithNothingToGoOnSaysSo() {
        checked("quiet.example.com", 0, 0, 0, null);
        assertEquals("P4: nothing in the results points here yet", model(h -> true).startText(0));
    }

    @Test
    void theCopiedCsvStaysAsItWas() {
        checked("a.example.com", 1, 0, 0, null, finding("high"));
        ResultsTableModel m = model(h -> true);
        assertTrue(m.csv(new int[] {0}).startsWith("Host,Risk,Scope,Type,Infostealer,Work,Host logins,DB records,Change,"
                + "Latest breach,Login page,Status\n"));
    }
}
