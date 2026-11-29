package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Color;
import java.awt.Component;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.UIManager;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Triage;
import pro.hirdman.radar.model.Risk;

class ResultsTableTest {

    static final String D = "example.com";

    final ResultStore store = new ResultStore();
    final ResultsTableModel model = new ResultsTableModel(store, h -> true);
    final ResultsTable table = new ResultsTable(model);

    void checked(String host, int stealer, int work, int personal, long db, String severity) {
        List<Finding> f = severity == null ? List.of()
                : List.of(new Finding("k", severity, "tentative", "Leak", "", "", ""));
        store.apply(D, new Check(false, host, work, personal, db, 0, stealer, true, f), Instant.EPOCH);
    }

    void show() {
        model.setDomain(D);
    }

    JLabel cell(int viewRow, int col) {
        Component c = table.prepareRenderer(table.getCellRenderer(viewRow, col), viewRow, col);
        return (JLabel) c;
    }

    List<String> viewHosts() {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < table.getRowCount(); i++) {
            out.add((String) table.getValueAt(i, ResultsTableModel.HOST));
        }
        return out;
    }

    static boolean dark() {
        return RiskColors.dark(UIManager.getColor("Table.background"));
    }

    @Test
    void rendererIsNotHtml() {
        checked("a.example.com", 0, 0, 0, 0, null);
        show();
        for (int c = 0; c < table.getColumnCount(); c++) {
            JComponent r = cell(0, c);
            assertEquals(Boolean.TRUE, r.getClientProperty("html.disable"));
        }
        JLabel l = cell(0, ResultsTableModel.HOST);
        l.setText("<html><b>x</b></html>");
        assertNull(l.getClientProperty("html"));
    }

    @Test
    void riskWordAndNonZeroCountsAreColored() {
        checked("a.example.com", 3, 0, 5, 9, "high");
        checked("b.example.com", 0, 2, 0, 0, "medium");
        show();
        boolean dark = dark();
        assertEquals("High", cell(0, ResultsTableModel.RISK).getText());
        assertEquals(RiskColors.text(Risk.HIGH, dark), cell(0, ResultsTableModel.RISK).getForeground());
        assertEquals(RiskColors.text(Risk.HIGH, dark), cell(0, ResultsTableModel.STEALER).getForeground());
        assertEquals(table.getForeground(), cell(0, ResultsTableModel.WORK).getForeground());
        assertEquals(RiskColors.text(Risk.MEDIUM, dark), cell(0, ResultsTableModel.PERSONAL).getForeground());
        assertEquals(table.getForeground(), cell(0, ResultsTableModel.DB).getForeground());
        assertEquals(table.getForeground(), cell(0, ResultsTableModel.HOST).getForeground());
        assertEquals(RiskColors.text(Risk.MEDIUM, dark), cell(1, ResultsTableModel.RISK).getForeground());
        assertEquals(RiskColors.text(Risk.HIGH, dark), cell(1, ResultsTableModel.WORK).getForeground());
        assertEquals(table.getForeground(), cell(1, ResultsTableModel.STEALER).getForeground());
    }

    @Test
    void noneAndLowRiskStayNeutral() {
        checked("a.example.com", 0, 0, 0, 0, "low");
        checked("b.example.com", 0, 0, 0, 0, null);
        show();
        assertEquals("Low", cell(0, ResultsTableModel.RISK).getText());
        assertEquals(table.getForeground(), cell(0, ResultsTableModel.RISK).getForeground());
        assertEquals("", cell(1, ResultsTableModel.RISK).getText());
    }

    @Test
    void riskColorsFollowTheCellBackground() {
        checked("a.example.com", 3, 0, 5, 0, "high");
        show();
        for (int rgb : new int[] {0x383838, 0x333333, 0xEEEEEE, 0xF2F2F2}) {
            java.awt.Color bg = new java.awt.Color(rgb);
            table.setBackground(bg);
            boolean dark = RiskColors.dark(bg);
            JLabel risk = cell(0, ResultsTableModel.RISK);
            assertEquals(bg, risk.getBackground());
            assertEquals(RiskColors.text(Risk.HIGH, dark), risk.getForeground());
            assertTrue(RiskColors.contrast(risk.getForeground(), bg) >= RiskColors.MIN_CONTRAST, Integer.toHexString(rgb));
            assertEquals(RiskColors.text(Risk.MEDIUM, dark), cell(0, ResultsTableModel.PERSONAL).getForeground());
        }
        // A background no risk colour reads on: the theme's text colour.
        table.setBackground(new java.awt.Color(0x808080));
        assertEquals(table.getForeground(), cell(0, ResultsTableModel.RISK).getForeground());
    }

    @Test
    void countsAreRightAlignedWithThousandsSeparators() {
        checked("a.example.com", 10016, 1234, 0, 43778, null);
        store.apply(D, new Check(false, "b.example.com", 0, 0, 0, 0, 0, false, List.of()), Instant.EPOCH);
        show();
        assertEquals("10,016", cell(0, ResultsTableModel.STEALER).getText());
        assertEquals("1,234", cell(0, ResultsTableModel.WORK).getText());
        assertEquals("0", cell(0, ResultsTableModel.PERSONAL).getText());
        assertEquals("43,778", cell(0, ResultsTableModel.DB).getText());
        for (int c : new int[] {ResultsTableModel.STEALER, ResultsTableModel.WORK, ResultsTableModel.PERSONAL, ResultsTableModel.DB}) {
            assertEquals(javax.swing.SwingConstants.RIGHT, cell(0, c).getHorizontalAlignment());
            assertEquals(javax.swing.SwingConstants.RIGHT, cell(1, c).getHorizontalAlignment());
            assertEquals("", cell(1, c).getText());
        }
        assertEquals(javax.swing.SwingConstants.LEADING, cell(0, ResultsTableModel.HOST).getHorizontalAlignment());
        assertEquals(javax.swing.SwingConstants.LEADING, cell(0, ResultsTableModel.STATUS).getHorizontalAlignment());
        // Copies and exports keep plain numbers.
        assertEquals("10016", model.text(0, ResultsTableModel.STEALER));
        assertTrue(model.csv(new int[] {0}).contains(",10016,1234,0,43778,"));
    }

    @Test
    void selectedRowsUseTheSelectionColors() {
        checked("a.example.com", 3, 0, 0, 0, "high");
        show();
        table.setRowSelectionInterval(0, 0);
        assertEquals(table.getSelectionForeground(), cell(0, ResultsTableModel.RISK).getForeground());
    }

    @Test
    void countsSortAsNumbersWithBlanksFirst() {
        checked("a.example.com", 10, 0, 0, 0, null);
        checked("b.example.com", 9, 0, 0, 0, null);
        checked("c.example.com", 100, 0, 0, 0, null);
        store.apply(D, new Check(false, "d.example.com", 0, 0, 0, 0, 0, false, List.of()), Instant.EPOCH);
        show();
        table.getRowSorter().setSortKeys(List.of(new RowSorter.SortKey(ResultsTableModel.STEALER, SortOrder.ASCENDING)));
        assertEquals(List.of("d.example.com", "b.example.com", "a.example.com", "c.example.com"), viewHosts());
        table.getRowSorter().setSortKeys(List.of(new RowSorter.SortKey(ResultsTableModel.RISK, SortOrder.DESCENDING)));
        checked("e.example.com", 0, 0, 0, 0, "medium");
        model.refresh();
        assertEquals("e.example.com", viewHosts().get(0));
    }

    @Test
    void selectionIsByHostAndSurvivesRefresh() {
        checked("a.example.com", 0, 0, 0, 0, null);
        checked("b.example.com", 0, 0, 0, 0, null);
        show();
        table.getRowSorter().setSortKeys(List.of(new RowSorter.SortKey(ResultsTableModel.HOST, SortOrder.DESCENDING)));
        table.setRowSelectionInterval(0, 0);
        assertEquals(List.of("b.example.com"), table.selected().stream().map(HostResult::host).toList());
        checked("0.example.com", 0, 0, 0, 0, "high");
        table.refreshKeepingSelection();
        assertEquals(List.of("b.example.com"), table.selected().stream().map(HostResult::host).toList());
        assertEquals(3, table.getRowCount());
    }

    @Test
    void anUnchangedRefreshKeepsTheSelectionAndItsLead() {
        checked("a.example.com", 0, 0, 0, 0, null);
        checked("b.example.com", 0, 0, 0, 0, null);
        checked("c.example.com", 0, 0, 0, 0, null);
        show();
        table.setRowSelectionInterval(0, 1);
        model.refresh();
        table.refreshKeepingSelection();
        assertEquals(List.of("a.example.com", "b.example.com"), table.selectedHosts());
        assertEquals(1, table.getSelectionModel().getLeadSelectionIndex());
        assertEquals(0, table.getSelectionModel().getAnchorSelectionIndex());
    }

    @Test
    void selectedModelRowsFollowTheView() {
        checked("a.example.com", 0, 0, 0, 0, null);
        checked("b.example.com", 0, 0, 0, 0, null);
        show();
        table.getRowSorter().setSortKeys(List.of(new RowSorter.SortKey(ResultsTableModel.HOST, SortOrder.DESCENDING)));
        table.setRowSelectionInterval(0, 1);
        assertEquals("""
                Host,Risk,Scope,Type,Infostealer,Work,Host logins,DB records,Change,Latest breach,Login page,Status
                b.example.com,,in,,0,0,0,0,,,,Checked (nothing found)
                a.example.com,,in,,0,0,0,0,,,,Checked (nothing found)
                """, model.csv(table.selectedModelRows()));
    }

    @Test
    void theStartHereCellTipListsTheReasons() {
        checked("a.example.com", 5, 0, 0, 0, "high");
        show();
        java.awt.Rectangle start = table.getCellRect(0, ResultsTableModel.START, true);
        assertEquals("P3: 5 infostealer records", table.getToolTipText(move(start)));
        assertEquals("P3", cell(0, ResultsTableModel.START).getText());
    }

    @Test
    void aRecentBreachCellGetsASoftBackgroundThatStaysReadable() {
        long year = java.time.LocalDate.now(java.time.ZoneOffset.UTC).getYear();
        store.apply(D, new Check(false, "new.example.com", 1, 0, 0, 0, 0, true,
                List.of(new Finding("k", "high", "tentative", "Leak", "", "", "")),
                List.of(new pro.hirdman.radar.api.ServerEvent.BreachSource("S", String.valueOf(year), 4))), Instant.EPOCH);
        checked("old.example.com", 1, 0, 0, 0, "high");
        show();
        // One renderer serves every cell: read each colour before asking for the next cell.
        int fresh = viewHosts().indexOf("new.example.com");
        int stale = viewHosts().indexOf("old.example.com");
        JLabel recent = cell(fresh, ResultsTableModel.LATEST);
        Color washed = recent.getBackground();
        Color text = recent.getForeground();
        Color plain = cell(fresh, ResultsTableModel.HOST).getBackground();
        Color oldLatest = cell(stale, ResultsTableModel.LATEST).getBackground();
        Color oldHost = cell(stale, ResultsTableModel.HOST).getBackground();
        assertNotEquals(plain, washed);
        assertEquals(oldHost, oldLatest);
        assertTrue(RiskColors.contrast(text, washed) >= RiskColors.MIN_CONTRAST);
    }

    @Test
    void theLatestBreachCellTipListsTheSources() {
        store.apply(D, new Check(false, "a.example.com", 1, 0, 0, 0, 0, true,
                List.of(new Finding("k", "high", "tentative", "Leak", "", "", "")),
                List.of(new pro.hirdman.radar.api.ServerEvent.BreachSource("Stealer Logs", "2024-03", 4))), Instant.EPOCH);
        show();
        java.awt.Rectangle latest = table.getCellRect(0, ResultsTableModel.LATEST, true);
        java.awt.Rectangle host = table.getCellRect(0, ResultsTableModel.HOST, true);
        java.awt.Rectangle status = table.getCellRect(0, ResultsTableModel.STATUS, true);
        assertEquals("Breach sources: Stealer Logs 4 (2024-03). Newer leaks may exist: not every record is dated."
                + " Infostealer records and some sources carry no date, so an empty date does not mean an old leak.",
                table.getToolTipText(move(latest)));
        assertEquals(null, table.getToolTipText(move(host)));
        assertEquals("Checked 1970-01-01 00:00 UTC", table.getToolTipText(move(status)));
    }

    java.awt.event.MouseEvent move(java.awt.Rectangle r) {
        return new java.awt.event.MouseEvent(table, java.awt.event.MouseEvent.MOUSE_MOVED, 0, 0, r.x + 2, r.y + 2, 0, false);
    }

    @Test
    void columnsAreSizedToTheirContentAndStatusTakesTheRest() {
        ResultsTable t = new ResultsTable(new ResultsTableModel(new ResultStore(), h -> true));
        java.awt.FontMetrics fm = t.getFontMetrics(t.getFont());
        javax.swing.table.TableColumnModel cols = t.getColumnModel();
        assertTrue(cols.getColumn(ResultsTableModel.STATUS).getPreferredWidth() >= fm.stringWidth("Checked (nothing found)"));
        for (int c = 0; c < cols.getColumnCount(); c++) {
            // The name and the sort arrow fit.
            assertTrue(cols.getColumn(c).getPreferredWidth() >= fm.stringWidth(t.getColumnName(c)) + 16, t.getColumnName(c));
        }
        assertTrue(cols.getColumn(2).getPreferredWidth() < cols.getColumn(ResultsTableModel.STATUS).getPreferredWidth());
        assertEquals(Integer.MAX_VALUE, cols.getColumn(ResultsTableModel.STATUS).getMaxWidth());
        for (int c = 1; c < cols.getColumnCount() - 1; c++) {
            assertTrue(cols.getColumn(c).getMaxWidth() < Integer.MAX_VALUE, t.getColumnName(c));
        }
    }

    @Test
    void hostIsAsWideAsTheLongestNameAndStatusGetsTheRest() {
        checked("a.example.com", 0, 0, 0, 0, null);
        checked("a-rather-long-subdomain-name.example.com", 0, 0, 0, 0, null);
        show();
        java.awt.FontMetrics fm = table.getFontMetrics(table.getFont());
        javax.swing.table.TableColumnModel cols = table.getColumnModel();
        javax.swing.table.TableColumn host = cols.getColumn(ResultsTableModel.HOST);
        int longest = fm.stringWidth("a-rather-long-subdomain-name.example.com");
        assertTrue(host.getPreferredWidth() >= longest && host.getPreferredWidth() <= longest + 32, host.getPreferredWidth() + "");
        assertTrue(host.getMaxWidth() > host.getPreferredWidth(), "a drag may widen Host");
        table.setSize(2000, 400);
        table.doLayout();
        assertEquals(host.getPreferredWidth(), host.getWidth());
        int others = 0;
        for (int c = 0; c < ResultsTableModel.STATUS; c++) {
            assertEquals(cols.getColumn(c).getPreferredWidth(), cols.getColumn(c).getWidth(), table.getColumnName(c));
            others += cols.getColumn(c).getWidth();
        }
        assertEquals(2000 - others, cols.getColumn(ResultsTableModel.STATUS).getWidth());
        // The widest name grows the column on the next refresh.
        checked("an-even-longer-subdomain-name-than-the-other-one.example.com", 0, 0, 0, 0, null);
        model.refresh();
        assertTrue(host.getPreferredWidth() >= fm.stringWidth("an-even-longer-subdomain-name-than-the-other-one.example.com"));
    }

    @Test
    void tabLeavesTheTable() {
        java.util.Set<java.awt.AWTKeyStroke> forward = table.getFocusTraversalKeys(java.awt.KeyboardFocusManager.FORWARD_TRAVERSAL_KEYS);
        java.util.Set<java.awt.AWTKeyStroke> backward = table.getFocusTraversalKeys(java.awt.KeyboardFocusManager.BACKWARD_TRAVERSAL_KEYS);
        assertTrue(forward.contains(javax.swing.KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_TAB, 0)), forward.toString());
        assertTrue(backward.contains(javax.swing.KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_TAB,
                java.awt.event.InputEvent.SHIFT_DOWN_MASK)), backward.toString());
        table.updateUI();
        assertTrue(table.getFocusTraversalKeys(java.awt.KeyboardFocusManager.FORWARD_TRAVERSAL_KEYS)
                .contains(javax.swing.KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_TAB, 0)));
    }

    @Test
    void headersExplainTheirColumns() {
        ResultsTable t = new ResultsTable(new ResultsTableModel(new ResultStore(), h -> true));
        javax.swing.table.JTableHeader h = t.getTableHeader();
        List<String> tips = new java.util.ArrayList<>();
        for (int c = 0; c < t.getColumnCount(); c++) {
            java.awt.Rectangle r = h.getHeaderRect(c);
            tips.add(h.getToolTipText(new java.awt.event.MouseEvent(h, java.awt.event.MouseEvent.MOUSE_MOVED, 0, 0,
                    r.x + r.width / 2, r.y + 2, 0, false)));
        }
        assertEquals(java.util.Arrays.asList(null,
                "Where to start, P1 first: a score from the login page seen in Burp (VPN, sign-on or remote access 3, other known"
                        + " product or HTTP auth 2, password form 1), Infostealer 3, Work 2 and Host logins 1, a breach in the last 12"
                        + " months 1 and the server's top importance 2. Worked out here, not saved or sent. Hover a cell for the"
                        + " reasons. The table starts in this order, hosts in scope first.",
                "Highest severity among the host's findings.",
                "In or out of Burp's target scope.",
                "How important the server finds the subdomain. Remote access: mail, owa, vpn, sso, auth, login, adfs, citrix,"
                        + " rdp. Business systems: admin, git, jira, confluence, wiki, crm, erp, portal, jenkins, grafana, intranet."
                        + " API/dev: api, dev, test, stage, uat, beta, demo. Other: the rest. The server reads every part of the"
                        + " name and takes the highest, so wiki-dev is Business systems. Empty when the server did not say.",
                "Infostealer log records that mention the host.",
                "Breach records with work email addresses.",
                "Breach records with credentials for a site on this host, whoever they belong to. For a public service these"
                        + " are its users.",
                "Records in breached databases that mention the host, with an email or a URL.",
                "Counts up or down since the host's previous check; new: a first check that found leaks. Hover a cell for the"
                        + " previous counts.",
                "Newest known breach date among the 10 largest breach sources. Infostealer logs, database records and some"
                        + " sources have no date, so newer leaks may exist. Hover a cell for the sources.",
                "A login page seen in Burp traffic for this host.",
                "Issues of Medium severity or higher that Burp holds for the host, not counting this plugin's own. Read from Burp"
                        + " when the domain is shown, then kept up to date from the scanner. Not saved.",
                "Whether Burp has traffic for the host: yes after a request passed Burp or the site map holds a response, no when"
                        + " it holds none, blank until Burp was asked. Worked out here, not saved.",
                "Your own status for the host, as in Burp's Organizer: New, In progress, Done, Ignored or Reported. Press F2 on the"
                        + " cell or use the right-click menu to change it and to add a note; hover a cell to read the note. Saved"
                        + " in the project and in the JSON export, never sent to the server.",
                "Hover a cell for the time of the last check."), tips);
    }

    @Test
    void restoringABigSelectionFiresOneFinalEvent() {
        for (int i = 0; i < 1000; i++) {
            checked(String.format("h%04d.example.com", i), 0, 0, 0, 0, null);
        }
        show();
        table.setRowSelectionInterval(0, 999);
        table.removeRowSelectionInterval(500, 500);
        List<Boolean> events = new java.util.ArrayList<>();
        table.getSelectionModel().addListSelectionListener(e -> events.add(e.getValueIsAdjusting()));
        table.refreshKeepingSelection();
        assertEquals(999, table.getSelectedRowCount());
        assertTrue(!table.isRowSelected(500) && table.isRowSelected(499) && table.isRowSelected(501));
        // One event as the refresh clears the rows, one as the hosts are selected again; not one per row.
        assertTrue(events.stream().filter(adjusting -> !adjusting).count() <= 2, events.size() + " events");
    }

    @Test
    void headerNamesAreMeasuredWithTheHeaderFont() {
        ResultsTable t = new ResultsTable(new ResultsTableModel(new ResultStore(), h -> true));
        java.awt.Font big = new java.awt.Font(java.awt.Font.DIALOG, java.awt.Font.BOLD, 40);
        t.getTableHeader().setFont(big);
        java.awt.FontMetrics fm = t.getFontMetrics(big);
        for (int c = 1; c < t.getColumnCount(); c++) {
            assertTrue(t.getColumnModel().getColumn(c).getPreferredWidth() >= fm.stringWidth(t.getColumnName(c)) + 16,
                    t.getColumnName(c));
        }
    }

    @Test
    void triageSortsInTheOrderOfTheWorkflowNotByLetters() {
        checked("a.example.com", 0, 0, 0, 0, null);
        checked("b.example.com", 0, 0, 0, 0, null);
        checked("c.example.com", 0, 0, 0, 0, null);
        store.triage(List.of("a.example.com"), t -> new Triage(Triage.Status.REPORTED, ""));
        store.triage(List.of("b.example.com"), t -> new Triage(Triage.Status.DONE, ""));
        show();
        table.getRowSorter().setSortKeys(List.of(new RowSorter.SortKey(ResultsTableModel.TRIAGE, SortOrder.ASCENDING)));
        assertEquals(List.of("c.example.com", "b.example.com", "a.example.com"), viewHosts());
    }

    @Test
    void theTriageTooltipIsTheNote() {
        checked("a.example.com", 0, 0, 0, 0, null);
        store.triage(List.of("a.example.com"), t -> new Triage(Triage.Status.DONE, "Checked by hand."));
        show();
        int col = table.convertColumnIndexToView(ResultsTableModel.TRIAGE);
        java.awt.Rectangle r = table.getCellRect(0, col, true);
        java.awt.event.MouseEvent e = new java.awt.event.MouseEvent(table, java.awt.event.MouseEvent.MOUSE_MOVED, 0, 0,
                r.x + 1, r.y + 1, 0, false);
        assertEquals("Note: Checked by hand.", table.getToolTipText(e));
    }

    @Test
    void communityHidesTheBurpIssuesColumnOnly() {
        assertEquals(16, table.getColumnCount());
        table.hideBurpIssues();
        assertEquals(15, table.getColumnCount());
        List<String> names = new ArrayList<>();
        for (int c = 0; c < table.getColumnCount(); c++) {
            names.add(table.getColumnName(c));
        }
        assertTrue(names.contains("Traffic") && !names.contains("Burp issues"), names.toString());
        assertEquals("Status", names.get(names.size() - 1));
        assertEquals(16, model.getColumnCount());
        checked("a.example.com", 0, 0, 0, 0, null);
        show();
        assertEquals("a.example.com", table.getValueAt(0, ResultsTableModel.HOST));
    }

    @Test
    void burpIssuesSortAsCountsWithBlankLast() {
        checked("a.example.com", 1, 0, 0, 0, "high");
        checked("b.example.com", 1, 0, 0, 0, "high");
        checked("c.example.com", 1, 0, 0, 0, "high");
        ResultsTableModelTest.Marks marks = new ResultsTableModelTest.Marks();
        marks.burp.put("a.example.com", 10);
        marks.burp.put("b.example.com", 2);
        model.setMarks(marks);
        show();
        table.getRowSorter().setSortKeys(List.of(new RowSorter.SortKey(ResultsTableModel.BURP, SortOrder.DESCENDING)));
        assertEquals(List.of("a.example.com", "b.example.com", "c.example.com"), viewHosts());
    }

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    void stringColumnsCompareByCodePointNotByCollator() {
        javax.swing.table.TableRowSorter<ResultsTableModel> sorter =
                (javax.swing.table.TableRowSorter<ResultsTableModel>) table.getRowSorter();
        for (int c : new int[] {ResultsTableModel.HOST, ResultsTableModel.SCOPE, ResultsTableModel.CHANGE,
                ResultsTableModel.LATEST, ResultsTableModel.LOGIN, ResultsTableModel.STATUS, ResultsTableModel.TRAFFIC}) {
            java.util.Comparator order = sorter.getComparator(c);
            assertTrue(order.compare("B", "a") < 0, "column " + c);
        }
    }

    @Test
    void theHostWidthIsFittedOnlyWhenTheSetOfHostsChanges() {
        checked("a.example.com", 1, 0, 0, 0, "high");
        show();
        long first = model.hostsVersion();
        // Another count on the same host: the same hosts.
        checked("a.example.com", 2, 0, 0, 0, "high");
        model.refresh();
        assertEquals(first, model.hostsVersion());
        checked("longer-name.example.com", 1, 0, 0, 0, "high");
        model.refresh();
        assertTrue(model.hostsVersion() != first);
    }

    int hostWidth() {
        return table.getColumnModel().getColumn(table.convertColumnIndexToView(ResultsTableModel.HOST)).getPreferredWidth();
    }

    @Test
    void hostIsFittedAgainAfterTheColumnsAreRebuilt() {
        checked("a-rather-long-subdomain-name.example.com", 0, 0, 0, 0, null);
        show();
        int fitted = hostWidth();
        table.createDefaultColumnsFromModel();
        assertEquals(fitted, hostWidth());
        assertTrue(fitted > 75);
        model.fireTableStructureChanged();
        assertEquals(fitted, hostWidth());
        for (int c = 0; c < table.getColumnCount(); c++) {
            assertNotEquals(75, table.getColumnModel().getColumn(c).getPreferredWidth(), table.getColumnName(c));
        }
    }

    @Test
    void rowsArrivingAfterAnEmptyStartRefitHost() {
        show();
        int empty = hostWidth();
        checked("a-rather-long-subdomain-name.example.com", 0, 0, 0, 0, null);
        model.refresh();
        assertTrue(hostWidth() > empty);
    }

    @Test
    void aDragSurvivesRowUpdatesAndEndsWithTheDomain() {
        checked("a.example.com", 0, 0, 0, 0, null);
        show();
        int fitted = hostWidth();
        javax.swing.table.TableColumn host = table.getColumnModel().getColumn(ResultsTableModel.HOST);
        table.getTableHeader().setResizingColumn(host);
        host.setWidth(fitted + 200);
        table.getTableHeader().setResizingColumn(null);
        checked("b.example.com", 0, 0, 0, 0, null);
        model.refresh();
        assertEquals(fitted + 200, hostWidth());
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        model.setDomain("other.org");
        assertTrue(hostWidth() < fitted + 200);
    }

    @Test
    void hostFitsTheFontTheRendererUses() {
        checked("a-rather-long-subdomain-name.example.com", 0, 0, 0, 0, null);
        show();
        java.awt.Font bold = table.getFont().deriveFont(java.awt.Font.BOLD, table.getFont().getSize2D() + 6);
        table.setFont(bold);
        int need = table.getFontMetrics(bold).stringWidth("a-rather-long-subdomain-name.example.com");
        assertTrue(hostWidth() >= need + 16, hostWidth() + " < " + need);
    }

    @Test
    void hostKeepsItsFittedWidthInANarrowViewport() {
        String longest = "very-long-internal-service-name.dev.example.com";
        checked("a.example.com", 0, 0, 0, 0, null);
        checked(longest, 0, 0, 0, 0, null);
        show();
        java.awt.FontMetrics fm = table.getFontMetrics(table.getFont());
        javax.swing.JScrollPane scroll = new javax.swing.JScrollPane(table);
        for (int w : new int[] {1280, 1000}) {
            scroll.setSize(w, 400);
            scroll.doLayout();
            scroll.getViewport().doLayout();
            table.doLayout();
            int visible = scroll.getViewport().getWidth();
            int need = Math.min(fm.stringWidth(longest), visible / 2);
            int actual = table.getColumnModel().getColumn(table.convertColumnIndexToView(ResultsTableModel.HOST)).getWidth();
            assertTrue(actual >= need, "viewport " + visible + ": Host is " + actual + " px, needs " + need);
        }
    }

    @Test
    void anExtremeNameIsCappedAtHalfTheTable() {
        checked("x".repeat(400) + ".example.com", 0, 0, 0, 0, null);
        show();
        table.setSize(1000, 300);
        table.doLayout();
        assertTrue(hostWidth() <= 500, hostWidth() + "");
    }

    @Test
    void overviewKeepsItsDomainWidthInANarrowViewport() {
        String name = "a-rather-long-domain-name-for-the-overview.example.com";
        store.apply(name, new Check(false, "x." + name, 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        OverviewPane pane = new OverviewPane(store, d -> { });
        pane.refresh();
        javax.swing.JScrollPane scroll = (javax.swing.JScrollPane) pane.component();
        scroll.setSize(300, 300);
        scroll.doLayout();
        scroll.getViewport().doLayout();
        pane.table.doLayout();
        java.awt.FontMetrics fm = pane.table.getFontMetrics(pane.table.getFont());
        int need = Math.min(fm.stringWidth(name), scroll.getViewport().getWidth() / 2);
        int actual = pane.table.getColumnModel().getColumn(DomainsOverviewModel.DOMAIN).getWidth();
        assertTrue(actual >= need, "Domain is " + actual + " px, needs " + need);
    }

    @Test
    void overviewFitsItsDomainColumn() {
        store.apply("a-rather-long-domain-name-for-the-overview.example.com",
                new Check(false, "x.a-rather-long-domain-name-for-the-overview.example.com", 0, 0, 0, 0, 0, true, List.of()),
                Instant.EPOCH);
        OverviewPane pane = new OverviewPane(store, d -> { });
        pane.refresh();
        java.awt.FontMetrics fm = pane.table.getFontMetrics(pane.table.getFont());
        int w = pane.table.getColumnModel().getColumn(DomainsOverviewModel.DOMAIN).getPreferredWidth();
        assertTrue(w >= fm.stringWidth("a-rather-long-domain-name-for-the-overview.example.com"), w + "");
        pane.table.createDefaultColumnsFromModel();
        assertEquals(w, pane.table.getColumnModel().getColumn(DomainsOverviewModel.DOMAIN).getPreferredWidth());
        for (int c = 0; c < pane.table.getColumnCount(); c++) {
            assertNotEquals(75, pane.table.getColumnModel().getColumn(c).getPreferredWidth());
        }
    }
}
