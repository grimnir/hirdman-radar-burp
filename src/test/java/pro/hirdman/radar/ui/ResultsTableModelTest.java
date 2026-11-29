package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;
import pro.hirdman.radar.model.Triage;

class ResultsTableModelTest {

    static final String D = "example.com";

    final ResultStore store = new ResultStore();

    static Finding finding(String severity) {
        return new Finding("stealer", severity, "tentative", "Leak " + severity, "", "", "");
    }

    void checked(String host, int stealer, int work, int personal, long email, long url, Finding... findings) {
        store.apply(D, new Check(false, host, work, personal, email, url, stealer, true, List.of(findings)), Instant.EPOCH);
    }

    void notChecked(String host) {
        store.apply(D, new Check(false, host, 0, 0, 0, 0, 0, false, List.of()), Instant.EPOCH);
    }

    ResultsTableModel model(Predicate<String> inScope) {
        ResultsTableModel m = new ResultsTableModel(store, inScope);
        m.setDomain(D);
        return m;
    }

    static List<String> hosts(ResultsTableModel m) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < m.getRowCount(); i++) {
            out.add((String) m.getValueAt(i, ResultsTableModel.HOST));
        }
        return out;
    }

    @Test
    void aRowSeenInResponsesSaysSoInItsStatusUntilItIsChecked() {
        store.foundSeen(D, List.of("sso.example.com"));
        ResultsTableModel m = model(h -> true);
        int row = hosts(m).indexOf("sso.example.com");
        assertEquals("Not checked yet (seen in responses)", m.getValueAt(row, ResultsTableModel.STATUS));
        checked("sso.example.com", 1, 0, 0, 0, 0);
        m.refresh();
        assertEquals("Checked (nothing found)", m.getValueAt(hosts(m).indexOf("sso.example.com"), ResultsTableModel.STATUS));
    }

    @Test
    void theCardLineAddsTheTrendAndTheTopSourcesOnTheirOwnLines() {
        store.apply(D, new Check(false, "a.example.com", 0, 0, 0, 0, 1, true, List.of(finding("high")),
                List.of(new BreachSource("Stealer Logs", "2024-03", 7)), null, false), Instant.EPOCH);
        store.card(D, new pro.hirdman.radar.model.DomainCard(120L, 45L, "high", 612, 400));
        store.restoreHistories(Map.of(D, pro.hirdman.radar.model.DomainHistory.EMPTY
                .with(new pro.hirdman.radar.model.DomainHistory.Entry(Instant.parse("2026-08-01T10:00:00Z"), 1, 1, 1, 4, 0, 0, 0))
                .with(new pro.hirdman.radar.model.DomainHistory.Entry(Instant.parse("2026-11-01T10:00:00Z"), 1, 1, 1, 9, 0, 0, 0))));
        List<String> lines = model(h -> true).cardLine().lines().toList();
        assertEquals(3, lines.size());
        assertEquals("example.com: 120 emails and 45 URLs in breached databases, risk High. 612 subdomains found, 400 checked.",
                lines.get(0));
        assertTrue(lines.get(1).startsWith("Trend over 2 checks"), lines.get(1));
        assertEquals("Top sources: Stealer Logs (2024-03): 1 host, 7 records. One record may count for several hosts.", lines.get(2));
    }

    @Test
    void aDomainWithNoCardHistoryOrSourcesHasNoCardLine() {
        checked("a.example.com", 0, 0, 0, 0, 0);
        assertEquals("", model(h -> true).cardLine());
    }

    @Test
    void columnsAreTheSpecOnes() {
        ResultsTableModel m = model(h -> true);
        List<String> names = new ArrayList<>();
        for (int i = 0; i < m.getColumnCount(); i++) {
            names.add(m.getColumnName(i));
        }
        assertEquals(List.of("Host", "Start here", "Risk", "Scope", "Type", "Infostealer", "Work", "Host logins", "DB records", "Change", "Latest breach", "Login page",
                "Burp issues", "Traffic", "Triage", "Status"), names);
    }

    @Test
    void sortsByRiskThenHost() {
        checked("c.example.com", 0, 0, 0, 0, 0);
        checked("d.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("a.example.com", 0, 0, 2, 0, 0, finding("medium"));
        checked("b.example.com", 4, 0, 0, 0, 0, finding("high"));
        ResultsTableModel m = model(h -> true);
        assertEquals(List.of("b.example.com", "d.example.com", "a.example.com", "c.example.com"), hosts(m));
        assertEquals(Risk.HIGH, m.getValueAt(0, ResultsTableModel.RISK));
        assertEquals(Risk.NONE, m.getValueAt(3, ResultsTableModel.RISK));
    }

    @Test
    void notCheckedShowsBlankCounts() {
        notChecked("old.example.com");
        store.found(D, List.of("new.example.com"));
        checked("vpn.example.com", 12, 3, 40, 5, 2, finding("high"));
        ResultsTableModel m = model(h -> true);
        assertEquals(List.of("vpn.example.com", "new.example.com", "old.example.com"), hosts(m));
        for (int col = ResultsTableModel.STEALER; col <= ResultsTableModel.DB; col++) {
            assertEquals("", m.getValueAt(1, col));
            assertEquals("", m.getValueAt(2, col));
        }
        assertEquals("Not checked yet", m.getValueAt(1, ResultsTableModel.STATUS));
        assertEquals("Check failed", m.getValueAt(2, ResultsTableModel.STATUS));
        assertEquals(12, m.getValueAt(0, ResultsTableModel.STEALER));
        assertEquals(3, m.getValueAt(0, ResultsTableModel.WORK));
        assertEquals(40, m.getValueAt(0, ResultsTableModel.PERSONAL));
        assertEquals(7L, m.getValueAt(0, ResultsTableModel.DB));
        assertEquals("Checked (leaks found)", m.getValueAt(0, ResultsTableModel.STATUS));
    }

    @Test
    void filtersWork() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("b.example.com", 0, 0, 0, 0, 0);
        notChecked("c.example.com");
        ResultsTableModel m = model(h -> h.equals("a.example.com") || h.equals("c.example.com"));
        assertEquals(ResultsFilter.ALL, m.filter());
        assertEquals(3, m.getRowCount());
        assertEquals("in", m.getValueAt(0, ResultsTableModel.SCOPE));
        // Hosts out of scope come after those in scope.
        assertEquals("out", m.getValueAt(2, ResultsTableModel.SCOPE));
        m.setFilter(ResultsFilter.WITH_LEAKS);
        assertEquals(List.of("a.example.com"), hosts(m));
        m.setFilter(ResultsFilter.FAILED);
        assertEquals(List.of("c.example.com"), hosts(m));
        m.setFilter(ResultsFilter.NOT_CHECKED_YET);
        assertEquals(List.of(), hosts(m));
        store.found(D, List.of("d.example.com"));
        m.refresh();
        assertEquals(List.of("d.example.com"), hosts(m));
        m.setFilter(ResultsFilter.IN_SCOPE);
        assertEquals(List.of("a.example.com", "c.example.com"), hosts(m));
        m.setFilter(ResultsFilter.ALL);
        assertEquals(4, m.getRowCount());
    }

    @Test
    void loginPageWithLeaksKeepsHostsWorthAuthTesting() {
        LoginPage owa = new LoginPage(LoginPage.Kind.KNOWN_PATH, "Outlook on the web", "/owa/");
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("b.example.com", 0, 0, 0, 0, 0);
        checked("c.example.com", 0, 0, 3, 0, 0, finding("medium"));
        store.found(D, List.of("d.example.com"));
        store.noteLogin("a.example.com", owa);
        store.noteLogin("b.example.com", owa);
        store.noteLogin("d.example.com", owa);
        ResultsTableModel m = model(h -> true);
        m.setFilter(ResultsFilter.LOGIN_WITH_LEAKS);
        assertEquals(List.of("a.example.com"), hosts(m));
    }

    @Test
    void filterLabelsAreTheSpecOnes() {
        assertEquals(List.of("All", "With leaks", "Login page + leaks", "New since last check", "Not checked yet", "Check failed",
                "In scope", "Leaks + Burp findings", "Leaks, no traffic yet", "Breach in last 6 months",
                "Breach in last 12 months", "Breach in last 24 months", "Checked more than 7 days ago", "Not triaged"),
                List.of(ResultsFilter.values()).stream().map(ResultsFilter::toString).toList());
    }

    @Test
    void summaryCountsLeaksAndUnchecked() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("b.example.com", 0, 0, 0, 0, 0);
        notChecked("c.example.com");
        ResultsTableModel m = model(h -> true);
        assertEquals("3 hosts, 1 with leaks, 1 failed", m.summary());
        m.setFilter(ResultsFilter.WITH_LEAKS);
        assertEquals("3 hosts, 1 with leaks, 1 failed", m.summary());
        store.found(D, List.of("d.example.com", "e.example.com"));
        m.refresh();
        assertEquals("5 hosts, 1 with leaks, 2 not checked yet, 1 failed", m.summary());
    }

    @Test
    void theStatusTipSaysWhenTheHostWasChecked() {
        Instant at = Instant.parse("2026-11-18T11:05:00Z");
        store.apply(D, new Check(false, "a.example.com", 0, 0, 0, 0, 1, true, List.of(finding("high"))), at);
        store.apply(D, new Check(false, "b.example.com", 0, 0, 0, 0, 0, true, List.of()), at);
        store.apply(D, new Check(false, "c.example.com", 0, 0, 0, 0, 0, false, List.of()), at);
        store.found(D, List.of("d.example.com"));
        ResultsTableModel m = model(h -> true);
        Map<String, String> tips = new HashMap<>();
        for (int row = 0; row < m.getRowCount(); row++) {
            tips.put(m.rowAt(row).host(), m.statusText(row));
        }
        assertEquals("Checked 2026-11-18 11:05 UTC", tips.get("a.example.com"));
        assertEquals("Checked 2026-11-18 11:05 UTC", tips.get("b.example.com"));
        assertEquals("Last tried 2026-11-18 11:05 UTC", tips.get("c.example.com"));
        assertEquals(null, tips.get("d.example.com"));
        assertTrue(tips.containsKey("d.example.com"));
    }

    @Test
    void summaryOmitsZeroNotCheckedAndSaysOneHost() {
        checked("b.example.com", 0, 0, 0, 0, 0);
        assertEquals("1 host, 0 with leaks", model(h -> true).summary());
        assertEquals("", new ResultsTableModel(store, h -> true).summary());
    }

    @Test
    void showsOnlyTheChosenDomainAndFollowsTheStore() {
        checked("a.example.com", 0, 0, 0, 0, 0);
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        ResultsTableModel m = model(h -> true);
        assertEquals(List.of("a.example.com"), hosts(m));
        m.setDomain("other.org");
        assertEquals(List.of("x.other.org"), hosts(m));
        assertEquals("other.org", m.domain());
        store.apply("other.org", new Check(false, "y.other.org", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        assertEquals(1, m.getRowCount());
        m.refresh();
        assertEquals(2, m.getRowCount());
    }

    @Test
    void rowsGiveHostsCsvAndNotChecked() {
        checked("vpn.example.com", 12, 3, 40, 5, 2, finding("high"));
        notChecked("old.example.com");
        notChecked("old2.example.com");
        ResultsTableModel m = model(h -> !h.startsWith("old2"));
        assertEquals("vpn.example.com", m.rowAt(0).host());
        assertEquals(List.of("old.example.com", "old2.example.com"), m.failed());
        assertEquals("""
                Host,Risk,Scope,Type,Infostealer,Work,Host logins,DB records,Change,Latest breach,Login page,Status
                vpn.example.com,High,in,,12,3,40,7,new,,,Checked (leaks found)
                old2.example.com,,out,,,,,,,,,Check failed
                """, m.csv(new int[] {0, 2}));
        store.noteLogin("vpn.example.com", new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"));
        m.refresh();
        assertEquals("FortiGate SSL VPN", m.getValueAt(0, ResultsTableModel.LOGIN));
        assertEquals("", m.getValueAt(1, ResultsTableModel.LOGIN));
        assertEquals("High", m.text(0, ResultsTableModel.RISK));
        assertEquals("12", m.text(0, ResultsTableModel.STEALER));
    }

    @Test
    void scopeIsAskedOncePerHostUntilItIsForgotten() {
        checked("a.example.com", 0, 0, 0, 0, 0);
        checked("b.example.com", 0, 0, 0, 0, 0);
        java.util.Set<String> scope = new java.util.HashSet<>();
        int[] asked = {0};
        ResultsTableModel m = model(h -> {
            asked[0]++;
            return scope.contains(h);
        });
        assertEquals(2, asked[0]);
        m.refresh();
        m.refresh();
        assertEquals(2, asked[0]);
        scope.add("a.example.com");
        m.forgetScope();
        m.refresh();
        assertEquals(4, asked[0]);
        assertEquals("in", m.getValueAt(hosts(m).indexOf("a.example.com"), ResultsTableModel.SCOPE));
    }

    @Test
    void aFailedReAskAfterAScopeChangeAsksEveryHostAgain() {
        checked("a.example.com", 0, 0, 0, 0, 0);
        boolean[] answer = {true};
        boolean[] fail = {false};
        ResultsTableModel m = new ResultsTableModel(store, h -> {
            if (fail[0]) {
                fail[0] = false;
                throw new IllegalStateException("Burp is busy");
            }
            return answer[0];
        });
        m.scopeInBackground(Runnable::run, Runnable::run, () -> { });
        m.setDomain(D);
        m.refresh();
        assertEquals("in", m.getValueAt(0, ResultsTableModel.SCOPE));
        answer[0] = false;
        fail[0] = true;
        m.forgetScope();
        m.refresh();
        m.refresh();
        assertEquals("out", m.getValueAt(0, ResultsTableModel.SCOPE));
    }

    @Test
    void theTriageColumnShowsTheStatusAndTheNoteIsItsTooltip() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("b.example.com", 0, 0, 0, 0, 0);
        store.triage(List.of("a.example.com"), t -> new Triage(Triage.Status.IN_PROGRESS, "Call the owner.\nTwice."));
        ResultsTableModel m = model(h -> true);
        int a = hosts(m).indexOf("a.example.com");
        int b = hosts(m).indexOf("b.example.com");
        assertEquals("In progress", m.getValueAt(a, ResultsTableModel.TRIAGE));
        assertEquals("New", m.getValueAt(b, ResultsTableModel.TRIAGE));
        assertEquals("Note: Call the owner.\nTwice.", m.triageText(a));
        assertNull(m.triageText(b));
        assertEquals(ResultsTableModel.TRIAGE + 1, ResultsTableModel.STATUS);
        assertEquals(m.getColumnCount() - 1, ResultsTableModel.STATUS);
        assertFalse(m.csv(new int[] {a}).contains("Call the owner"), "the CSV columns are not changed here");
        assertFalse(m.csv(new int[] {a}).contains("Triage"));
    }

    @Test
    void aNoteThatLooksLikeHtmlIsNeverATooltipStart() {
        checked("a.example.com", 0, 0, 0, 0, 0);
        store.triage(List.of("a.example.com"), t -> new Triage(Triage.Status.DONE, "<html><b>x</b>"));
        assertFalse(model(h -> true).triageText(0).startsWith("<html>"));
    }

    @Test
    void theNotTriagedFilterKeepsTheHostsThatAreStillNew() {
        checked("a.example.com", 0, 0, 0, 0, 0);
        checked("b.example.com", 0, 0, 0, 0, 0);
        checked("c.example.com", 0, 0, 0, 0, 0);
        store.triage(List.of("a.example.com"), t -> new Triage(Triage.Status.IGNORED, ""));
        store.triage(List.of("b.example.com"), t -> new Triage(Triage.Status.NEW, "only a note"));
        ResultsTableModel m = model(h -> true);
        m.setFilter(ResultsFilter.NOT_TRIAGED);
        assertEquals(List.of("b.example.com", "c.example.com"), hosts(m));
        store.triage(List.of("c.example.com"), t -> new Triage(Triage.Status.DONE, ""));
        m.refresh();
        assertEquals(List.of("b.example.com"), hosts(m));
    }

    @Test
    void cellsAreReadOnly() {
        checked("a.example.com", 0, 0, 0, 0, 0);
        ResultsTableModel m = model(h -> true);
        for (int c = 0; c < m.getColumnCount(); c++) {
            assertTrue(!m.isCellEditable(0, c));
        }
    }

    @Test
    void latestBreachAndItsSourcesAreShown() {
        store.apply(D, new Check(false, "vpn.example.com", 3, 0, 0, 0, 1, true, List.of(finding("high")),
                List.of(new BreachSource("Stealer Logs", "2024-03", 12), new BreachSource("<html><img src=x>", "2012", 3),
                        new BreachSource("No date", null, 1))), Instant.EPOCH);
        checked("clean.example.com", 0, 0, 0, 0, 0);
        notChecked("old.example.com");
        ResultsTableModel m = model(h -> true);
        assertEquals("2024-03", m.getValueAt(0, ResultsTableModel.LATEST));
        assertEquals("", m.getValueAt(1, ResultsTableModel.LATEST));
        assertEquals("", m.getValueAt(2, ResultsTableModel.LATEST));
        // Never starts with <html>, so Swing shows it as text.
        assertEquals("Breach sources: Stealer Logs 12 (2024-03); <html><img src=x> 3 (2012); No date 1 (no date). Newer leaks may exist: not every record is dated.",
                m.sourcesText(0));
        assertEquals(null, m.sourcesText(1));
    }

    @Test
    void countsHostsWithLeaksOutOfScopeOverTheWholeDomain() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("b.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("c.example.com", 0, 0, 0, 0, 0);
        notChecked("d.example.com");
        ResultsTableModel m = model(h -> h.equals("a.example.com"));
        assertEquals(1, m.leaksOutOfScope());
        m.setFilter(ResultsFilter.IN_SCOPE);
        assertEquals(1, m.leaksOutOfScope());
        assertTrue(m.inScope("a.example.com"));
        assertTrue(!m.inScope("b.example.com"));
    }

    @Test
    void csvQuotesCellsAndDefusesFormulas() {
        checked("a.example.com", 0, 0, 0, 0, 0);
        store.noteLogin("a.example.com", new LoginPage(LoginPage.Kind.KNOWN_PATH, "=HYPERLINK(\"x\"),y", "/login"));
        ResultsTableModel m = model(h -> true);
        assertEquals("a.example.com,,in,,0,0,0,0,,,\"'=HYPERLINK(\"\"x\"\"),y\",Checked (nothing found)",
                m.csv(new int[] {0}).lines().toList().get(1));
    }

    @Test
    void anUnchangedRefreshFiresNothing() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        ResultsTableModel m = model(h -> true);
        List<javax.swing.event.TableModelEvent> events = new ArrayList<>();
        m.addTableModelListener(events::add);
        m.refresh();
        assertEquals(0, events.size());
        checked("a.example.com", 2, 0, 0, 0, 0, finding("high"));
        m.refresh();
        assertEquals(1, events.size());
        assertEquals("2", m.text(0, ResultsTableModel.STEALER));
    }

    @Test
    void theChangeColumnComparesWithThePreviousCheck() {
        checked("a.example.com", 3, 0, 1, 0, 0, finding("high"));
        checked("b.example.com", 0, 0, 0, 0, 0);
        notChecked("c.example.com");
        store.apply(D, new Check(false, "a.example.com", 0, 1, 0, 0, 15, true, List.of(finding("high"))), Instant.EPOCH.plusSeconds(60));
        ResultsTableModel m = model(h -> true);
        assertEquals(List.of("a.example.com", "b.example.com", "c.example.com"), hosts(m));
        assertEquals("Infostealer +12", m.getValueAt(0, ResultsTableModel.CHANGE));
        assertEquals("", m.getValueAt(1, ResultsTableModel.CHANGE));
        assertEquals("", m.getValueAt(2, ResultsTableModel.CHANGE));
        assertEquals("Previous check 1970-01-01 00:00 UTC: Infostealer 3, Work 0, Host logins 1, DB records 0.", m.previousText(0));
        assertEquals("First check of this host.", m.previousText(1));
        assertEquals(null, m.previousText(2));
    }

    @Test
    void newSinceLastCheckShowsRisesAndFirstChecksWithLeaks() {
        checked("up.example.com", 3, 0, 0, 0, 0, finding("high"));
        checked("down.example.com", 3, 0, 0, 0, 0, finding("high"));
        checked("same.example.com", 3, 0, 0, 0, 0, finding("high"));
        checked("clean.example.com", 0, 0, 0, 0, 0);
        Instant later = Instant.EPOCH.plusSeconds(60);
        store.apply(D, new Check(false, "up.example.com", 0, 0, 0, 0, 4, true, List.of(finding("high"))), later);
        store.apply(D, new Check(false, "down.example.com", 0, 0, 0, 0, 1, true, List.of(finding("high"))), later);
        store.apply(D, new Check(false, "same.example.com", 0, 0, 0, 0, 3, true, List.of(finding("high"))), later);
        store.apply(D, new Check(false, "clean.example.com", 0, 0, 0, 0, 0, true, List.of()), later);
        checked("first.example.com", 2, 0, 0, 0, 0, finding("high"));
        ResultsTableModel m = model(h -> true);
        m.setFilter(ResultsFilter.NEW_SINCE_LAST_CHECK);
        assertEquals(List.of("first.example.com", "up.example.com"), hosts(m));
    }

    @Test
    void theDbCellOfADomainScanRootSaysItCountsTheWholeDomain() {
        store.apply(D, new Check(true, D, 0, 0, 100, 20, 0, true, List.of(finding("low"))), Instant.EPOCH);
        checked("a." + D, 0, 0, 0, 5, 0, finding("low"));
        ResultsTableModel m = model(h -> true);
        int root = hosts(m).indexOf(D);
        int sub = hosts(m).indexOf("a." + D);
        assertEquals("DB records for the domain and all its subdomains.", m.dbText(root));
        assertEquals(null, m.dbText(sub));
    }

    @Test
    void thePreviousTooltipSaysWhenDbRecordsAreNotCompared() {
        store.apply(D, new Check(true, D, 0, 0, 100, 20, 0, true, List.of(finding("low"))), Instant.EPOCH);
        store.apply(D, new Check(false, D, 0, 0, 5, 0, 0, true, List.of(finding("low"))), Instant.EPOCH.plusSeconds(60));
        ResultsTableModel m = model(h -> true);
        String tip = m.previousText(hosts(m).indexOf(D));
        assertTrue(tip.contains("DB records are not compared: they were counted for the whole domain then and for the host alone now."), tip);
    }

    @Test
    void theTypeColumnNamesTheServersPriorityAndIsEmptyWithoutOne() {
        store.found(D, List.of("vpn." + D, "dev." + D, "crm." + D, "blog." + D, "x." + D),
                Map.of("vpn." + D, 3, "crm." + D, 2, "dev." + D, 1, "blog." + D, 0));
        ResultsTableModel m = model(h -> true);
        Map<String, String> types = new HashMap<>();
        for (int i = 0; i < m.getRowCount(); i++) {
            types.put((String) m.getValueAt(i, ResultsTableModel.HOST), m.text(i, ResultsTableModel.TYPE));
        }
        assertEquals(Map.of("vpn." + D, "Remote access", "crm." + D, "Business systems", "dev." + D, "API/dev", "blog." + D, "Other",
                "x." + D, ""), types);
        assertEquals("Type", m.getColumnName(ResultsTableModel.TYPE));
    }

    /** Marks from plain maps; a host that is not in a map is unknown. */
    static final class Marks implements HostMarks {
        final Map<String, Integer> burp = new HashMap<>();
        final Map<String, Boolean> traffic = new HashMap<>();
        final List<String> shown = new ArrayList<>();

        @Override
        public boolean hasBurpIssues() {
            return true;
        }

        @Override
        public int burpIssues(String host) {
            return burp.getOrDefault(host, -1);
        }

        @Override
        public Boolean traffic(String host) {
            return traffic.get(host);
        }

        @Override
        public void shown(String domain) {
            shown.add(domain);
        }
    }

    @Test
    void burpIssuesAndTrafficShowWhenKnownAndStayBlankOtherwise() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("b.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("c.example.com", 1, 0, 0, 0, 0, finding("high"));
        Marks marks = new Marks();
        marks.burp.put("a.example.com", 3);
        marks.burp.put("b.example.com", 0);
        marks.traffic.put("a.example.com", true);
        marks.traffic.put("b.example.com", false);
        ResultsTableModel m = model(h -> true);
        m.setMarks(marks);
        assertEquals(3, m.getValueAt(0, ResultsTableModel.BURP));
        assertEquals(0, m.getValueAt(1, ResultsTableModel.BURP));
        assertEquals("", m.getValueAt(2, ResultsTableModel.BURP));
        assertEquals("yes", m.getValueAt(0, ResultsTableModel.TRAFFIC));
        assertEquals("no", m.getValueAt(1, ResultsTableModel.TRAFFIC));
        assertEquals("", m.getValueAt(2, ResultsTableModel.TRAFFIC));
    }

    @Test
    void theLeaksAndBurpFindingsFilterNeedsBothAndTheLeaksNoTrafficFilterNeedsKnownNoTraffic() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("b.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("c.example.com", 1, 0, 0, 0, 0, finding("high"));
        checked("d.example.com", 0, 0, 0, 0, 0);
        Marks marks = new Marks();
        marks.burp.put("a.example.com", 2);
        marks.burp.put("b.example.com", 0);
        marks.burp.put("d.example.com", 5);
        marks.traffic.put("a.example.com", true);
        marks.traffic.put("b.example.com", false);
        marks.traffic.put("d.example.com", false);
        ResultsTableModel m = model(h -> true);
        m.setMarks(marks);
        m.setFilter(ResultsFilter.BURP_FINDINGS);
        assertEquals(List.of("a.example.com"), hosts(m));
        m.setFilter(ResultsFilter.NO_TRAFFIC);
        assertEquals(List.of("b.example.com"), hosts(m));
        marks.traffic.put("b.example.com", true);
        m.refresh();
        assertEquals(List.of(), hosts(m));
    }

    @Test
    void withoutMarksNothingIsKnown() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        ResultsTableModel m = model(h -> true);
        assertEquals("", m.getValueAt(0, ResultsTableModel.BURP));
        assertEquals("", m.getValueAt(0, ResultsTableModel.TRAFFIC));
        m.setFilter(ResultsFilter.NO_TRAFFIC);
        assertEquals(List.of(), hosts(m));
    }

    @Test
    void theMarksAreToldWhichDomainIsShownAndWhenItGrows() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        Marks marks = new Marks();
        ResultsTableModel m = new ResultsTableModel(store, h -> true);
        m.setMarks(marks);
        m.setDomain(D);
        m.refresh();
        m.refresh();
        assertEquals(List.of(D), marks.shown, "once for the domain, not on every refresh");
        checked("b.example.com", 1, 0, 0, 0, 0, finding("high"));
        m.refresh();
        assertEquals(List.of(D, D), marks.shown, "new hosts are read too");
        m.setDomain(D);
        assertEquals(List.of(D, D, D), marks.shown);
    }

    @Test
    void theCopiedCsvHasTheOriginalColumnsOnly() {
        checked("a.example.com", 1, 0, 0, 0, 0, finding("high"));
        Marks marks = new Marks();
        marks.burp.put("a.example.com", 2);
        ResultsTableModel m = model(h -> true);
        m.setMarks(marks);
        assertTrue(m.csv(new int[] {0}).startsWith("Host,Risk,Scope,Type,Infostealer,Work,Host logins,DB records,Change,Latest breach,"
                + "Login page,Status\n"), m.csv(new int[] {0}));
    }
}
