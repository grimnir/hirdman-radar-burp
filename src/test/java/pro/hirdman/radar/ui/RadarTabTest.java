package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.scope.ScopeChangeHandler;
import burp.api.montoya.ui.UserInterface;
import java.awt.Component;
import java.awt.event.KeyEvent;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;
import javax.swing.JMenuItem;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.Meta;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.config.Options;
import pro.hirdman.radar.config.ProjectSwitch;
import pro.hirdman.radar.jobs.Job;
import pro.hirdman.radar.jobs.JobKind;
import pro.hirdman.radar.jobs.JobQueue;
import pro.hirdman.radar.jobs.JobRunner;
import pro.hirdman.radar.jobs.MetaGate;
import pro.hirdman.radar.jobs.Sleeper;
import pro.hirdman.radar.jobs.TestJobs;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;

class RadarTabTest {

    static final String EMPTY = "No results yet. Enter a domain above, or right-click a host in Target, Proxy, Repeater or "
            + "Logger and choose Extensions > Hirdman Radar.";
    static final Meta META = TestRadar.META;

    final ResultStore store = new ResultStore();
    final MetaGate gate = new MetaGate();
    // An invalid server makes every queued job fail at once, so nothing reaches the network.
    final JobRunner runner = new JobRunner(() -> null, store, gate, Sleeper.real(), this::runOptions, e -> { }, e -> { });
    /** While set, the queue's worker waits in its job, so the job stays active. */
    volatile java.util.concurrent.CountDownLatch hold;

    JobRunner.RunOptions runOptions() {
        java.util.concurrent.CountDownLatch h = hold;
        if (h != null && Thread.currentThread().getName().equals("hirdman-radar-jobs")) {
            try {
                h.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return new JobRunner.RunOptions(null, "test", false, 5, true);
    }
    final JobQueue queue = new JobQueue(runner, j -> { }, TestJobs.timer());

    final Set<String> scope = java.util.concurrent.ConcurrentHashMap.newKeySet();
    /** Every URL Burp's scope was asked about. */
    final List<String> scopeAsked = new CopyOnWriteArrayList<>();
    final List<String> included = new CopyOnWriteArrayList<>();
    final List<String> infos = new CopyOnWriteArrayList<>();
    final List<String> errors = new CopyOnWriteArrayList<>();
    final List<List<HostResult>> reported = new ArrayList<>();
    final List<List<String>> siteMapped = new ArrayList<>();
    final List<List<HostResult>> organized = new ArrayList<>();
    final List<List<HostResult>> repeated = new ArrayList<>();
    final List<ScopeChangeHandler> scopeHandlers = new CopyOnWriteArrayList<>();
    final AtomicReference<Options> options = new AtomicReference<>(Options.defaults());
    final Map<String, Boolean> projectData = new HashMap<>();
    final ProjectSwitch projectSwitch = new ProjectSwitch(fake(PersistedObject.class, (m, a) -> switch (m) {
        case "getBoolean" -> projectData.get((String) a[0]);
        case "setBoolean" -> {
            projectData.put((String) a[0], (Boolean) a[1]);
            yield null;
        }
        default -> pro.hirdman.radar.burp.Fakes.DEFAULT;
    }));
    final Map<String, Boolean> prefs = new HashMap<>();
    final Map<String, Integer> intPrefs = new HashMap<>();
    final List<String> scopeHosts = new ArrayList<>();

    final MontoyaApi api = fake(MontoyaApi.class, Map.of(
            "userInterface", fake(UserInterface.class, Map.of()),
            "persistence", fake(Persistence.class, Map.of("preferences", fake(Preferences.class, (m, a) -> switch (m) {
                case "getBoolean" -> prefs.get((String) a[0]);
                case "setBoolean" -> {
                    prefs.put((String) a[0], (Boolean) a[1]);
                    yield null;
                }
                case "getInteger" -> intPrefs.get((String) a[0]);
                case "setInteger" -> {
                    intPrefs.put((String) a[0], (Integer) a[1]);
                    yield null;
                }
                default -> pro.hirdman.radar.burp.Fakes.DEFAULT;
            }))),
            "scope", fake(Scope.class, (m, a) -> switch (m) {
                case "isInScope" -> {
                    scopeAsked.add((String) a[0]);
                    yield scope.contains(a[0]);
                }
                case "includeInScope" -> {
                    included.add((String) a[0]);
                    scope.add((String) a[0]);
                    yield null;
                }
                case "registerScopeChangeHandler" -> {
                    scopeHandlers.add((ScopeChangeHandler) a[0]);
                    yield fake(Registration.class, Map.of());
                }
                default -> pro.hirdman.radar.burp.Fakes.DEFAULT;
            }),
            "logging", fake(Logging.class, (m, a) -> {
                if (m.equals("raiseInfoEvent")) {
                    infos.add((String) a[0]);
                } else if (m.equals("logToError")) {
                    errors.add(String.valueOf(a[0]));
                }
                return pro.hirdman.radar.burp.Fakes.DEFAULT;
            })));

    final TestRadar radar = new TestRadar();
    /** Stands in for Burp's main window. */
    final javax.swing.JPanel suiteFrame = new javax.swing.JPanel();

    final List<String> settingsOpened = new CopyOnWriteArrayList<>();

    RadarTab tab;

    RadarTab tab() {
        if (tab == null) {
            tab = new RadarTab(api, store, queue, gate, this::currentOptions, projectSwitch, () -> radar, rows -> {
                reported.add(rows);
                return 2 * rows.size();
            }, hosts -> {
                siteMapped.add(hosts);
                return "site map: " + hosts.size();
            }, rows -> {
                organized.add(rows);
                return "organizer: " + rows.size();
            }, rows -> {
                repeated.add(rows);
                return "repeater: " + rows.size();
            }, this::walk, () -> true, () -> suiteFrame, new Shortcuts(false, () -> settingsOpened.add("settings"),
                    (o, tls, rows, jobs) -> "diag tls=" + tls + " rows=" + rows + " jobs=" + jobs), Runnable::run);
        }
        return tab;
    }

    /** What RadarSettings gives: the options with the project switch. */
    Options currentOptions() {
        Options o = options.get();
        if (!projectSwitch.off()) {
            return o;
        }
        return new Options(o.serverUrl(), o.autoIssues(), o.includeOutOfScope(), o.lowest(), o.addToSiteMap(), o.watchTraffic(),
                o.recheckNotChecked(), o.attempts(), o.alwaysRescan(), true);
    }

    int walks;

    List<String> walk(java.util.function.Predicate<String> inScope) {
        walks++;
        return List.copyOf(scopeHosts);
    }

    @AfterEach
    void tearDown() {
        if (tab != null) {
            tab.close();
        }
        queue.shutdown();
    }

    static void drainEdt() throws Exception {
        SwingUtilities.invokeAndWait(() -> { });
    }

    void checked(String host, String severity) {
        List<Finding> f = severity == null ? List.of() : List.of(new Finding("k", severity, "tentative", "Leak", "", "", ""));
        store.apply("example.com", new Check(false, host, 0, 0, 0, 0, 1, true, f), Instant.EPOCH);
    }

    void fresh(String host) {
        store.apply("example.com", new Check(false, host, 0, 0, 0, 0, 0, true, List.of()), Instant.now());
    }

    void notChecked(String host) {
        store.apply("example.com", new Check(false, host, 0, 0, 0, 0, 0, false, List.of()), Instant.EPOCH);
    }

    List<String> menuItems() {
        tab().prepareRowMenu();
        List<String> out = new ArrayList<>();
        for (Component c : tab().rowMenu.getComponents()) {
            if (c instanceof JMenuItem i && i.isVisible()) {
                out.add(i.getText());
            }
        }
        return out;
    }

    JMenuItem menuItem(String text) {
        tab().prepareRowMenu();
        for (Component c : tab().rowMenu.getComponents()) {
            if (c instanceof JMenuItem i && i.getText().equals(text)) {
                return i;
            }
        }
        throw new AssertionError("no item " + text);
    }

    void selectAll() {
        tab().flush();
        tab().table.selectAll();
    }

    void twoDomains() {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 1, true,
                List.of(new Finding("k", "high", "tentative", "Leak", "", "", ""))), Instant.EPOCH);
        store.apply("other.org", new Check(false, "y.other.org", 0, 0, 0, 0, 1, true,
                List.of(new Finding("k", "high", "tentative", "Leak", "", "", ""))), Instant.EPOCH);
        tab().flush();
    }

    /** A login page viewer that notes what it is asked. */
    static final class SpyLogin implements LoginView {
        final List<String> shown = new ArrayList<>();
        int closed;
        int focused;
        final javax.swing.JLabel label = new javax.swing.JLabel("login");

        @Override
        public Component component() {
            return label;
        }

        @Override
        public void show(HostResult row, java.util.concurrent.Executor background) {
            shown.add(row == null ? "none" : row.host());
        }

        @Override
        public void close() {
            closed++;
        }

        @Override
        public void focus() {
            focused++;
        }
    }

    RadarTab tabWith(LoginView view) {
        tab = new RadarTab(api, store, queue, gate, this::currentOptions, projectSwitch, () -> radar, rows -> 0, hosts -> "",
                rows -> "", rows -> "", this::walk, () -> true, () -> suiteFrame, Shortcuts.NONE, Runnable::run, view);
        return tab;
    }

    @Test
    void theDetailsFollowTheSelectedHost() {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        tab().flush();
        assertEquals(DetailsPane.NONE, tab().details.text.getText());
        tab().table.selectHosts(Set.of("a.example.com"));
        assertTrue(tab().details.text.getText().startsWith("a.example.com: High risk.\n"), tab().details.text.getText());
        assertTrue(tab().details.text.getText().contains("Triage: New"));
        tab().table.selectAll();
        assertEquals("2 hosts selected. Select one host to see its details.", tab().details.text.getText());
        tab().table.clearSelection();
        assertEquals(DetailsPane.NONE, tab().details.text.getText());
        assertEquals(List.of("Details", "Login page"), List.of(tab().details.tabs.getTitleAt(0), tab().details.tabs.getTitleAt(1)));
    }

    @Test
    void aNoteTypedForTheSelectedHostShowsInItsDetails() {
        checked("a.example.com", "high");
        tab().flush();
        tab().table.selectHosts(Set.of("a.example.com"));
        store.triage(List.of("a.example.com"), t -> new pro.hirdman.radar.model.Triage(
                pro.hirdman.radar.model.Triage.Status.REPORTED, "Sent on Monday."));
        tab().flush();
        assertTrue(tab().details.text.getText().contains("Triage: Reported\nNote: Sent on Monday."), tab().details.text.getText());
    }

    @Test
    void enterInTheTableMovesTheKeyboardToTheDetails() {
        checked("a.example.com", "high");
        tab().flush();
        assertEquals("radar.details", tab().table.getInputMap(javax.swing.JComponent.WHEN_FOCUSED)
                .get(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0)));
        tab().table.getActionMap().get("radar.details").actionPerformed(new java.awt.event.ActionEvent(tab().table, 0, ""));
        assertEquals(1, tab().details.focusRequests);
    }

    @Test
    void theDividerHasItsOwnPreferenceKeyAndTheOldOnesAreUntouched() {
        tab().split.setSize(800, 601);
        tab().split.doLayout();
        tab().split.setDividerLocation(100);
        Component divider = ((javax.swing.plaf.basic.BasicSplitPaneUI) tab().split.getUI()).getDivider();
        divider.dispatchEvent(new java.awt.event.MouseEvent(divider, java.awt.event.MouseEvent.MOUSE_RELEASED, 0, 0, 1, 1, 1, false));
        assertEquals(Set.of("hirdman.radar.detailsDivider"), intPrefs.keySet());
        assertFalse(prefs.containsKey("hirdman.radar.detailsDivider"));
    }

    @Test
    void theLoginPageIsLookedUpOnlyWhileItsTabIsOpenAndForOneHost() {
        SpyLogin spy = new SpyLogin();
        checked("a.example.com", "high");
        checked("b.example.com", null);
        tabWith(spy).flush();
        assertEquals(spy.label, tab().details.tabs.getComponentAt(1));
        tab().table.selectHosts(Set.of("a.example.com"));
        assertEquals("none", spy.shown.get(spy.shown.size() - 1), "the Details tab is open: nothing is looked up");
        tab().details.tabs.setSelectedIndex(1);
        assertEquals("a.example.com", spy.shown.get(spy.shown.size() - 1));
        tab().table.selectAll();
        assertEquals("none", spy.shown.get(spy.shown.size() - 1), "two hosts: nothing to show");
        tab().table.selectHosts(Set.of("b.example.com"));
        assertEquals("b.example.com", spy.shown.get(spy.shown.size() - 1));
        tab().details.tabs.setSelectedIndex(0);
        assertEquals("none", spy.shown.get(spy.shown.size() - 1));
    }

    @Test
    void enterOnTheLoginTabFocusesTheViewerAndEscapeGoesBackFromBothTabs() {
        SpyLogin spy = new SpyLogin();
        tabWith(spy);
        tab().details.tabs.setSelectedIndex(1);
        tab().table.getActionMap().get("radar.details").actionPerformed(new java.awt.event.ActionEvent(tab().table, 0, ""));
        assertEquals(1, spy.focused);
        javax.swing.KeyStroke esc = javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0);
        assertEquals("radar.toTable", tab().details.tabs
                .getInputMap(javax.swing.JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).get(esc));
        assertEquals("radar.toTable", tab().details.text.getInputMap(javax.swing.JComponent.WHEN_FOCUSED).get(esc));
    }

    @Test
    void closingTheTabClosesTheLoginViewer() {
        SpyLogin spy = new SpyLogin();
        tabWith(spy);
        tab.close();
        assertEquals(1, spy.closed);
    }

    @Test
    void allDomainsIsTheFirstEntryAndOpensTheOverviewTable() {
        twoDomains();
        tab().domainBox.setSelectedItem(DomainsOverviewModel.ALL);
        assertNull(tab().model.domain());
        assertEquals(2, tab().overview.model.getRowCount());
        assertEquals("other.org", tab().overview.model.domainAt(0), "the domain with most High hosts first");
        assertTrue(tab().overview.component().isVisible());
        assertFalse(tab().table.getParent().getParent().isVisible(), "the host table is hidden");
        assertEquals("All domains", tab().domainBox.getSelectedItem());
        assertEquals("2 domains, 4 hosts, 3 with leaks", tab().summaryLabel.getText());
        // It is no domain of the store, and nothing was saved for it.
        assertEquals(List.of("example.com", "other.org"), store.domains());
        assertFalse(prefs.keySet().stream().anyMatch(k -> k.contains("All")), prefs.toString());
        // The tab keeps the overview over a refresh of the list.
        tab().flush();
        assertEquals("All domains", tab().domainBox.getSelectedItem());
    }

    @Test
    void hostOnlyControlsAreOffInTheOverviewAndBackAfterwards() {
        twoDomains();
        tab().domainBox.setSelectedItem(DomainsOverviewModel.ALL);
        assertFalse(tab().filterBox.isEnabled());
        assertFalse(tab().searchField.isEnabled());
        assertFalse(tab().staleButton.isVisible());
        tab().domainBox.setSelectedItem("other.org");
        assertTrue(tab().filterBox.isEnabled());
        assertTrue(tab().searchField.isEnabled());
        assertEquals("other.org", tab().model.domain());
        assertEquals(2, tab().model.getRowCount());
    }

    @Test
    void aDoubleClickOnAnOverviewRowOpensThatDomain() {
        twoDomains();
        tab().domainBox.setSelectedItem(DomainsOverviewModel.ALL);
        tab().overview.open(1);
        assertEquals("example.com", tab().domainBox.getSelectedItem());
        assertEquals("example.com", tab().model.domain());
        assertTrue(tab().filterBox.isEnabled());
        // The real thing: two clicks on the row.
        tab().domainBox.setSelectedItem(DomainsOverviewModel.ALL);
        java.awt.Rectangle r = tab().overview.table.getCellRect(0, 0, true);
        for (int clicks = 1; clicks <= 2; clicks++) {
            tab().overview.table.dispatchEvent(new java.awt.event.MouseEvent(tab().overview.table,
                    java.awt.event.MouseEvent.MOUSE_CLICKED, 0, 0, r.x + 2, r.y + 2, clicks, false));
        }
        assertEquals("other.org", tab().model.domain());
    }

    @Test
    void theOverviewFollowsTheStoreAndCopySummaryCoversEveryDomain() {
        twoDomains();
        tab().domainBox.setSelectedItem(DomainsOverviewModel.ALL);
        List<String> copied = new ArrayList<>();
        tab().clipboard = copied::add;
        store.apply("third.example.net", new Check(false, "z.third.example.net", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        tab().flush();
        assertEquals(3, tab().overview.model.getRowCount());
        for (Component c : tab().export.menu.getComponents()) {
            if (c instanceof JMenuItem i && i.getText().equals("Copy summary")) {
                i.doClick(0);
            }
        }
        assertEquals(1, copied.size());
        assertTrue(copied.get(0).startsWith("# Hirdman Radar: all domains\n\n## Hirdman Radar: other.org"), copied.get(0));
        assertTrue(copied.get(0).contains("## Hirdman Radar: third.example.net"), copied.get(0));
    }

    @Test
    void theOverviewTableNeverRendersHtmlFromTheServer() {
        twoDomains();
        store.card("example.com", new pro.hirdman.radar.model.DomainCard(1L, 1L, "<html><img src=x>", 1, 1));
        tab().domainBox.setSelectedItem(DomainsOverviewModel.ALL);
        javax.swing.JTable t = tab().overview.table;
        int row = 0;
        for (int i = 0; i < t.getRowCount(); i++) {
            if (t.getValueAt(i, DomainsOverviewModel.DOMAIN).equals("example.com")) {
                row = i;
            }
        }
        javax.swing.JLabel cell = (javax.swing.JLabel) t.prepareRenderer(t.getCellRenderer(row, DomainsOverviewModel.RISK), row,
                DomainsOverviewModel.RISK);
        assertEquals(Boolean.TRUE, cell.getClientProperty("html.disable"));
    }

    @Test
    void aFreshCheckOrARevealLeavesTheOverview() {
        twoDomains();
        tab().domainBox.setSelectedItem(DomainsOverviewModel.ALL);
        tab().reveal(List.of("x.other.org"));
        assertEquals("other.org", tab().domainBox.getSelectedItem());
        assertEquals("other.org", tab().model.domain());
        assertTrue(tab().filterBox.isEnabled());
    }

    @Test
    void theRowMenuHasTheTriageItemsAndTheFilterIsListed() {
        checked("a.example.com", "high");
        checked("b.example.com", "high");
        selectAll();
        List<String> items = menuItems();
        assertTrue(items.contains("Triage status of 2 hosts..."), items.toString());
        assertTrue(items.contains("Set triage status"), items.toString());
        assertTrue(filterNames().contains("Not triaged"));
        tab().table.clearSelection();
        assertFalse(menuItem("Triage and note...").isEnabled());
    }

    @Test
    void theTriageMenuSetsTheStatusAndTheTableShowsIt() {
        checked("a.example.com", "high");
        checked("b.example.com", "high");
        selectAll();
        tab().prepareRowMenu();
        javax.swing.JMenu menu = (javax.swing.JMenu) menuItem("Set triage status");
        ((JMenuItem) menu.getMenuComponent(2)).doClick(0);
        assertEquals(pro.hirdman.radar.model.Triage.Status.DONE, store.host("a.example.com").orElseThrow().triage().status());
        assertEquals(pro.hirdman.radar.model.Triage.Status.DONE, store.host("b.example.com").orElseThrow().triage().status());
        tab().flush();
        assertEquals("Done", tab().table.getValueAt(0, tab().table.convertColumnIndexToView(ResultsTableModel.TRIAGE)));
    }

    @Test
    void removingARowDropsItsTriageWithIt() {
        checked("a.example.com", "high");
        store.triage(List.of("a.example.com"), t -> new pro.hirdman.radar.model.Triage(
                pro.hirdman.radar.model.Triage.Status.REPORTED, "note"));
        selectAll();
        tab().confirmRemove = q -> true;
        menuItem("Remove from results").doClick(0);
        assertTrue(store.host("a.example.com").isEmpty());
        checked("a.example.com", "high");
        assertEquals(pro.hirdman.radar.model.Triage.NONE, store.host("a.example.com").orElseThrow().triage());
    }

    @Test
    void closeStopsTheBackgroundThreadsAndAWalkCutShortAsksNothing() throws Exception {
        Set<Thread> before = Set.copyOf(Thread.getAllStackTraces().keySet());
        java.util.concurrent.CountDownLatch walking = new java.util.concurrent.CountDownLatch(1);
        String sample = "https://a.example.com/login";
        scope.add(sample);
        tab = new RadarTab(api, store, queue, gate, this::currentOptions, projectSwitch, () -> radar, List::size, hosts -> {
            siteMapped.add(hosts);
            return "site map";
        }, rows -> "", rows -> "", inScope -> {
            walking.countDown();
            // A site map walk that ends on the interrupt, then asks Burp's scope about its samples.
            try {
                new java.util.concurrent.CountDownLatch(1).await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return inScope.test(sample) ? List.of("a.example.com") : List.of();
        }, () -> true, () -> suiteFrame, Shortcuts.NONE);
        List<String> dialogs = new CopyOnWriteArrayList<>();
        tab.confirm = q -> {
            dialogs.add("confirm " + q);
            return false;
        };
        tab.message = m -> dialogs.add("message " + m);
        int metaCalls = radar.metaCalls.get();
        tab.scopeCheck.button.doClick(0);
        assertTrue(walking.await(5, java.util.concurrent.TimeUnit.SECONDS));
        assertTrue(Thread.getAllStackTraces().keySet().stream().anyMatch(t -> !before.contains(t)
                && t.getName().equals("hirdman-radar-ui")));
        assertTrue(tab.close(java.time.Duration.ofSeconds(2)), "the walk ended within the wait");
        drainEdt();
        assertEquals(metaCalls, radar.metaCalls.get(), "the walk cut short does not ask the server for its limits");
        assertFalse(scopeAsked.contains(sample), "nor Burp's scope: " + scopeAsked);
        assertEquals(List.of(), dialogs, "and opens no dialog");
        assertFalse(Thread.getAllStackTraces().keySet().stream().anyMatch(t -> !before.contains(t) && t.isAlive()
                && t.getName().equals("hirdman-radar-ui")));
        // A task asked for after close does not start.
        checked("a.example.com", null);
        selectAll();
        menuItem("Add selected to site map").doClick(0);
        assertEquals(List.of(), siteMapped);
        assertEquals(List.of(), infos);
    }

    @Test
    void theWalkAsksBurpsScopeThroughTheTab() throws Exception {
        scope.add("https://a.example.com/login");
        tab = new RadarTab(api, store, queue, gate, this::currentOptions, projectSwitch, () -> radar, List::size, hosts -> "",
                rows -> "", rows -> "", inScope -> inScope.test("https://a.example.com/login") ? List.of("a.example.com") : List.of(),
                () -> true, () -> suiteFrame, Runnable::run);
        List<String> asked = new ArrayList<>();
        tab.confirm = q -> {
            asked.add(q);
            return false;
        };
        tab.scopeCheck.button.doClick(0);
        drainEdt();
        assertTrue(scopeAsked.contains("https://a.example.com/login"), scopeAsked.toString());
        assertEquals(1, asked.size(), asked.toString());
    }

    @Test
    void aSecondCopyIsNamedAtTheTopOfTheTab() {
        assertFalse(tab().otherCopy.isVisible());
        String text = "Another copy of Hirdman Radar is loaded (first.jar). Unload one in Extensions > Installed.";
        tab().showOtherCopy(text);
        assertTrue(tab().otherCopy.isVisible());
        assertEquals(text, tab().otherCopy.getText());
    }

    @Test
    void dialogsOpenOverBurpsMainWindow() {
        assertSame(suiteFrame, tab().dialogParent.get());
    }

    @Test
    void emptyStateUntilThereAreResults() {
        assertEquals(EMPTY, tab().emptyLabel.getText());
        assertTrue(tab().emptyCard.isVisible());
        checked("a.example.com", null);
        tab().flush();
        assertFalse(tab().emptyCard.isVisible());
        assertEquals("example.com", tab().model.domain());
        assertEquals("1 host, 0 with leaks", tab().summaryLabel.getText());
    }

    @Test
    void enterInTheDomainFieldChecksForLeaks() {
        tab().domainField.setText(" Example.com ");
        tab().domainField.postActionEvent();
        List<Job> jobs = queue.jobs();
        assertEquals(1, jobs.size());
        assertEquals(JobKind.FIND_AND_CHECK, jobs.get(0).kind());
        assertEquals("example.com", jobs.get(0).domain());
        assertFalse(jobs.get(0).rescan());
        assertEquals("example.com", tab().model.domain());
    }

    @Test
    void findSubdomainsWithRescan() {
        tab().domainField.setText("example.com");
        tab().rescanBox.setSelected(true);
        tab().findButton.doClick(0);
        Job j = queue.jobs().get(0);
        assertEquals(JobKind.FIND_SUBDOMAINS, j.kind());
        assertTrue(j.rescan());
        // Rescan is spent on one job: the next click must not rescan by accident.
        assertFalse(tab().rescanBox.isSelected());
        tab().checkButton.doClick(0);
        assertEquals(JobKind.FIND_AND_CHECK, queue.jobs().get(1).kind());
        assertFalse(queue.jobs().get(1).rescan());
        assertEquals(RadarTab.RESCAN_TIP, tab().rescanBox.getToolTipText());
    }

    @Test
    void blankDomainQueuesNothing() {
        tab().domainField.setText("   ");
        tab().checkButton.doClick(0);
        tab().findButton.doClick(0);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void buttonsHaveMnemonics() {
        assertEquals("Find subdomains", tab().findButton.getText());
        assertEquals(KeyEvent.VK_F, tab().findButton.getMnemonic());
        assertEquals("Find and check", tab().checkButton.getText());
        assertEquals(KeyEvent.VK_C, tab().checkButton.getMnemonic());
        assertEquals("Rescan", tab().rescanBox.getText());
        assertEquals(KeyEvent.VK_R, tab().rescanBox.getMnemonic());
        assertEquals(KeyEvent.VK_E, tab().export.button.getMnemonic());
        assertEquals(KeyEvent.VK_D, tab().domainLabel.getDisplayedMnemonic());
        assertSame(tab().domainField, tab().domainLabel.getLabelFor());
        assertEquals(KeyEvent.VK_S, tab().showLabel.getDisplayedMnemonic());
        assertSame(tab().filterBox, tab().showLabel.getLabelFor());
    }

    @Test
    void theDomainButtonsSayWhatTheySend() {
        assertEquals("List the subdomains of the domain without checking them. Sends only the domain name to the radar server.",
                tab().findButton.getToolTipText());
        assertEquals("Find the subdomains of the domain and check them for leaks. Sends the domain name to the radar server; "
                + "a repeat check also sends the subdomains that are new or not checked in the last 24 h.",
                tab().checkButton.getToolTipText());
        assertEquals("Scan the domain again instead of sending only its new subdomains and failed checks. A domain is rescanned "
                + "at most once an hour; until then the saved scan is shown. Hosts checked in the last 24 h are not checked "
                + "again. Unticks itself once the job is queued.", tab().rescanBox.getToolTipText());
        assertFalse(tab().rescanBox.getToolTipText().contains("key"));
    }

    @Test
    void rowMenuAlwaysOffersIssues() {
        // Rows checked before the scope or the settings changed can get their issues without a new check.
        checked("a.example.com", "high");
        selectAll();
        assertEquals(List.of("Check selected hosts", "Check the most important", "Check again", "Re-check failed", "Add selected to scope", "Add selected to site map",
                "Send login page to Organizer", "Send login page to Repeater", "Create issues for selected hosts", "Copy hosts", "Copy as CSV",
                "Copy for report", "Copy as URLs", "Triage and note...", "Set triage status", "Remove from results"), menuItems());
        options.set(new Options(Options.DEFAULT_SERVER, false, false, Risk.LOW, true, false, true, 5, false));
        assertTrue(menuItems().contains("Create issues for selected hosts"));
    }

    @Test
    void copyForReportCopiesOneMarkdownBlockPerSelectedHostWithoutTheNote() {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        store.triage(List.of("a.example.com"), t -> new pro.hirdman.radar.model.Triage(pro.hirdman.radar.model.Triage.Status.REPORTED,
                "Secret remark"));
        List<String> copied = new ArrayList<>();
        tab().clipboard = copied::add;
        selectAll();
        menuItem("Copy for report").doClick(0);
        assertEquals(1, copied.size());
        String text = copied.get(0);
        assertTrue(text.contains("### a.example.com\n"), text);
        assertTrue(text.contains("### b.example.com\n"), text);
        assertTrue(text.contains("- Counts only, records not verified\n"), text);
        assertFalse(text.contains("Secret"), text);
        assertFalse(text.contains("<"), text);
    }

    @Test
    void copyAsUrlsCopiesTheHttpsRootOfEachSelectedHost() {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        List<String> copied = new ArrayList<>();
        tab().clipboard = copied::add;
        selectAll();
        menuItem("Copy as URLs").doClick(0);
        assertEquals(List.of("https://a.example.com/\nhttps://b.example.com/"), copied);
    }

    @Test
    void theReportCopiesNeedASelection() {
        checked("a.example.com", null);
        tab().flush();
        assertFalse(menuItem("Copy for report").isEnabled());
        assertFalse(menuItem("Copy as URLs").isEnabled());
        tab().table.selectAll();
        assertTrue(menuItem("Copy for report").isEnabled());
        assertTrue(menuItem("Copy as URLs").isEnabled());
    }

    @Test
    void theBurpReportIsInTheExportMenuOnlyWhereBurpHasIssues() {
        assertTrue(exportItems().contains("Burp report (HTML)..."), exportItems().toString());
        tab = new RadarTab(api, store, queue, gate, options::get, projectSwitch, () -> radar, null, hosts -> "", rows -> "", rows -> "", this::walk,
                () -> true, () -> suiteFrame, Runnable::run);
        assertFalse(exportItems().contains("Burp report (HTML)..."), exportItems().toString());
    }

    List<String> exportItems() {
        List<String> items = new ArrayList<>();
        for (Component c : tab().export.menu.getComponents()) {
            if (c instanceof JMenuItem i) {
                items.add(i.getText());
            }
        }
        return items;
    }

    @Test
    void selectionDrivesTheMenu() {
        checked("a.example.com", null);
        tab().flush();
        assertFalse(menuItem("Check selected hosts").isEnabled());
        assertFalse(menuItem("Re-check failed").isEnabled());
        tab().table.selectAll();
        assertTrue(menuItem("Copy as CSV").isEnabled());
        notChecked("b.example.com");
        tab().flush();
        assertTrue(menuItem("Re-check failed").isEnabled());
    }

    @Test
    void addSelectedToScopeUsesTheHttpsRoot() {
        checked("a.example.com", null);
        selectAll();
        assertEquals("out", tab().model.getValueAt(0, ResultsTableModel.SCOPE));
        menuItem("Add selected to scope").doClick(0);
        assertEquals(List.of("https://a.example.com/"), included);
        tab().shown = () -> true;
        tab().tick();
        assertEquals("in", tab().model.getValueAt(0, ResultsTableModel.SCOPE));
    }

    @Test
    void withoutIssuesTheRowMenuOffersNone() {
        // Community Edition has no issues, so the item would only explain itself.
        tab = new RadarTab(api, store, queue, gate, options::get, projectSwitch, () -> radar, null, hosts -> "", rows -> "", rows -> "", this::walk,
                () -> true, () -> suiteFrame, Runnable::run);
        checked("a.example.com", "high");
        selectAll();
        assertFalse(menuItems().contains("Create issues for selected hosts"), menuItems().toString());
    }

    @Test
    void addSelectedToScopeRunsInTheBackground() {
        List<Runnable> later = new ArrayList<>();
        tab = new RadarTab(api, store, queue, gate, options::get, projectSwitch, () -> radar, List::size, hosts -> "", rows -> "", rows -> "", this::walk,
                () -> true, () -> suiteFrame, later::add);
        checked("a.example.com", null);
        selectAll();
        menuItem("Add selected to scope").doClick(0);
        assertEquals(List.of(), included);
        later.forEach(Runnable::run);
        assertEquals(List.of("https://a.example.com/"), included);
    }

    @Test
    void loginPagesGoToOrganizerFromTheSelectedRowsThatHaveOne() {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        selectAll();
        assertFalse(menuItem("Send login page to Organizer").isEnabled(), "no selected row has a login page");
        store.noteLogin("a.example.com", new LoginPage(LoginPage.Kind.KNOWN_PATH, "Outlook on the web", "/owa/"));
        selectAll();
        assertTrue(menuItem("Send login page to Organizer").isEnabled());
        menuItem("Send login page to Organizer").doClick(0);
        assertEquals(List.of(List.of("a.example.com")), organized.stream().map(r -> r.stream().map(HostResult::host).toList()).toList());
        assertEquals(List.of("organizer: 1"), infos);
    }

    @Test
    void loginPagesGoToRepeaterFromTheSelectedRowsThatHaveOne() {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        selectAll();
        assertFalse(menuItem("Send login page to Repeater").isEnabled(), "no selected row has a login page");
        store.noteLogin("a.example.com", new LoginPage(LoginPage.Kind.KNOWN_PATH, "Outlook on the web", "/owa/"));
        selectAll();
        JMenuItem item = menuItem("Send login page to Repeater");
        assertTrue(item.isEnabled());
        assertEquals("Nothing is sent until you click Send in Repeater", item.getToolTipText());
        item.doClick(0);
        assertEquals(List.of(List.of("a.example.com")), repeated.stream().map(r -> r.stream().map(HostResult::host).toList()).toList());
        assertEquals(List.of("repeater: 1"), infos);
    }

    @Test
    void repeaterWorksInAPrivateProject() {
        // Nothing goes to the radar server or the target: Burp's own request is opened in a tab.
        projectSwitch.set(true);
        checked("a.example.com", "high");
        store.noteLogin("a.example.com", new LoginPage(LoginPage.Kind.KNOWN_PATH, "Outlook on the web", "/owa/"));
        selectAll();
        assertTrue(menuItem("Send login page to Repeater").isEnabled());
        menuItem("Send login page to Repeater").doClick(0);
        assertEquals(1, repeated.size());
    }

    @Test
    void organizerWorksInAPrivateProject() {
        // Nothing leaves Burp: the item is copied from Burp's own stores.
        projectSwitch.set(true);
        checked("a.example.com", "high");
        store.noteLogin("a.example.com", new LoginPage(LoginPage.Kind.KNOWN_PATH, "Outlook on the web", "/owa/"));
        selectAll();
        menuItem("Send login page to Organizer").doClick(0);
        assertEquals(1, organized.size());
    }

    @Test
    void addSelectedToSiteMapLogsWhatHappened() {
        checked("a.example.com", null);
        selectAll();
        menuItem("Add selected to site map").doClick(0);
        assertEquals(List.of(List.of("a.example.com")), siteMapped);
        assertEquals(List.of("site map: 1"), infos);
    }


    @Test
    void checkSelectedAndRecheckQueueHostChecks() {
        checked("a.example.com", null);
        notChecked("b.example.com");
        notChecked("c.example.com");
        tab().flush();
        tab().table.setRowSelectionInterval(0, 0);
        menuItem("Check selected hosts").doClick(0);
        menuItem("Re-check failed").doClick(0);
        List<Job> jobs = queue.jobs();
        assertEquals(List.of(JobKind.CHECK_HOSTS, JobKind.CHECK_HOSTS), jobs.stream().map(Job::kind).toList());
        assertEquals(List.of("a.example.com"), jobs.get(0).hosts());
        assertEquals(List.of("b.example.com", "c.example.com"), jobs.get(1).hosts());
    }

    @Test
    void checkingMoreRowsThanOneServerCheckAsksFirst() {
        for (int i = 0; i < 51; i++) {
            notChecked("h" + i + ".example.com");
        }
        List<String> asked = new ArrayList<>();
        tab().confirm = q -> {
            asked.add(q);
            return false;
        };
        tab().flush();
        menuItem("Re-check failed").doClick(0);
        tab().table.selectAll();
        menuItem("Check selected hosts").doClick(0);
        menuItem("Check again").doClick(0);
        assertEquals(java.util.Collections.nCopies(3, "Send 51 host names to the Hirdman Radar server for a leak check?"), asked);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void theQuestionCountsOnlyHostsThatWillBeSent() {
        for (int i = 0; i < 80; i++) {
            if (i < 20) {
                fresh("h" + i + ".example.com");
            } else {
                notChecked("h" + i + ".example.com");
            }
        }
        List<String> asked = new ArrayList<>();
        tab().confirm = q -> {
            asked.add(q);
            return false;
        };
        tab().flush();
        selectAll();
        menuItem("Check selected hosts").doClick(0);
        menuItem("Check again").doClick(0);
        assertEquals(List.of("Send 60 host names to the Hirdman Radar server for a leak check?",
                "Send 80 host names to the Hirdman Radar server for a leak check?"), asked);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void checkingOnlyFreshRowsAsksNothing() {
        for (int i = 0; i < 60; i++) {
            fresh("h" + i + ".example.com");
        }
        List<String> asked = new ArrayList<>();
        tab().confirm = q -> {
            asked.add(q);
            return false;
        };
        tab().flush();
        selectAll();
        menuItem("Check selected hosts").doClick(0);
        assertEquals(List.of(), asked);
        assertEquals(1, queue.jobs().size());
    }

    @Test
    void checkAgainQueuesAForcedCheckOfTheSelectedRows() {
        checked("a.example.com", null);
        checked("b.example.com", "high");
        tab().flush();
        assertFalse(menuItem("Check again").isEnabled());
        selectAll();
        assertTrue(menuItem("Check again").isEnabled());
        menuItem("Check again").doClick(0);
        Job job = queue.jobs().get(0);
        assertTrue(job.force());
        assertEquals(java.util.Set.of("a.example.com", "b.example.com"), java.util.Set.copyOf(job.hosts()));
    }

    @Test
    void removeFromResultsDropsTheRows() {
        checked("a.example.com", null);
        checked("b.example.com", null);
        tab().flush();
        tab().table.setRowSelectionInterval(0, 0);
        menuItem("Remove from results").doClick(0);
        assertTrue(store.host("a.example.com").isEmpty());
        assertTrue(store.host("b.example.com").isPresent());
    }

    @Test
    void createIssuesReportsTheSelectedRows() {
        options.set(new Options(Options.DEFAULT_SERVER, false, false, Risk.LOW, true, false, true, 5, false));
        checked("a.example.com", "high");
        checked("b.example.com", null);
        selectAll();
        menuItem("Create issues for selected hosts").doClick(0);
        assertEquals(1, reported.size(), "one click asks Burp for its issues once");
        assertEquals(List.of("a.example.com", "b.example.com"), reported.get(0).stream().map(HostResult::host).toList());
        assertEquals(List.of("Hirdman Radar: created 4 issues for 2 hosts. " + HINT_1), infos);
    }

    static final String HINT_1 = "1 host with leaks is out of Burp's scope, so it gets no issues. Add it to scope,"
            + " or tick \"Include out-of-scope hosts\" in Settings > Extensions > Hirdman Radar.";
    static final String HINT_2 = "2 hosts with leaks are out of Burp's scope, so they get no issues. Add them to scope,"
            + " or tick \"Include out-of-scope hosts\" in Settings > Extensions > Hirdman Radar.";

    @Test
    void aLineSaysWhyHostsWithLeaksOutOfScopeGetNoIssues() {
        options.set(new Options(Options.DEFAULT_SERVER, true, false, Risk.LOW, true, false, true, 5, false));
        checked("a.example.com", "high");
        checked("b.example.com", "high");
        checked("c.example.com", null);
        selectAll();
        assertTrue(tab().scopeHint.isVisible());
        assertEquals(HINT_2, tab().scopeHint.getText());

        scope.add("https://a.example.com/");
        scopeHandlers.forEach(h -> h.scopeChanged(null));
        tab().flush();
        assertEquals(HINT_1, tab().scopeHint.getText());

        scope.add("https://b.example.com/");
        scopeHandlers.forEach(h -> h.scopeChanged(null));
        tab().flush();
        assertFalse(tab().scopeHint.isVisible());
    }

    @Test
    void noScopeLineWhenIssuesDoNotDependOnScope() {
        checked("a.example.com", "high");
        selectAll();
        assertFalse(tab().scopeHint.isVisible());
        options.set(new Options(Options.DEFAULT_SERVER, false, false, Risk.LOW, true, false, true, 5, false));
        tab().flush();
        assertFalse(tab().scopeHint.isVisible());
    }

    @Test
    void oneIssueForOneHostIsSingular() {
        tab = new RadarTab(api, store, queue, gate, options::get, projectSwitch, () -> radar, List::size, hosts -> "", rows -> "", rows -> "", this::walk,
                () -> true, () -> suiteFrame, Runnable::run);
        options.set(new Options(Options.DEFAULT_SERVER, false, false, Risk.LOW, true, false, true, 5, false));
        scope.add("https://a.example.com/");
        checked("a.example.com", "high");
        selectAll();
        menuItem("Create issues for selected hosts").doClick(0);
        assertEquals(List.of("Hirdman Radar: created 1 issue for 1 host"), infos);
    }

    @Test
    void ticksApplyStoreAndQueueChanges() {
        tab().shown = () -> true;
        tab().tick();
        assertTrue(tab().emptyCard.isVisible());
        checked("a.example.com", null);
        tab().tick();
        assertFalse(tab().emptyCard.isVisible());
        queue.submit(JobKind.FIND_SUBDOMAINS, "example.com", List.of(), false);
        tab().tick();
        assertFalse(tab().jobsScroll.isVisible());
        tab().jobsChanged();
        tab().tick();
        assertTrue(tab().jobsScroll.isVisible());
    }

    @Test
    void aJobChangeAloneLeavesTheTable() {
        checked("a.example.com", null);
        tab().shown = () -> true;
        tab().flush();
        java.util.concurrent.atomic.AtomicInteger refreshed = new java.util.concurrent.atomic.AtomicInteger();
        tab().model.addTableModelListener(e -> refreshed.incrementAndGet());
        queue.submit(JobKind.FIND_SUBDOMAINS, "example.com", List.of(), false);
        tab().jobsChanged();
        tab().tick();
        assertEquals(0, refreshed.get());
        assertTrue(tab().jobsScroll.isVisible());
        checked("b.example.com", null);
        tab().tick();
        assertEquals(1, refreshed.get());
    }

    @Test
    void aHiddenTabWaitsUntilItIsShown() {
        tab().shown = () -> false;
        checked("a.example.com", null);
        tab().tick();
        assertTrue(tab().emptyCard.isVisible());
        tab().shown = () -> true;
        tab().tick();
        assertFalse(tab().emptyCard.isVisible());
    }

    @Test
    void aScopeChangeInBurpReachesTheScopeColumn() {
        checked("a.example.com", null);
        selectAll();
        assertEquals("out", tab().model.getValueAt(0, ResultsTableModel.SCOPE));
        scope.add("https://a.example.com/");
        scopeHandlers.forEach(h -> h.scopeChanged(null));
        tab().flush();
        assertEquals("in", tab().model.getValueAt(0, ResultsTableModel.SCOPE));
    }

    @Test
    void middleClickLeavesTheSelection() {
        checked("a.example.com", null);
        checked("b.example.com", null);
        tab().flush();
        tab().table.setRowSelectionInterval(0, 0);
        tab().table.dispatchEvent(new java.awt.event.MouseEvent(tab().table, java.awt.event.MouseEvent.MOUSE_PRESSED, 0,
                java.awt.event.InputEvent.BUTTON2_DOWN_MASK, 5, tab().table.getRowHeight() + 1, 1, false,
                java.awt.event.MouseEvent.BUTTON2));
        assertEquals(List.of("a.example.com"), tab().table.selected().stream().map(HostResult::host).toList());
    }

    @Test
    void rightClickSelectsTheRowUnderThePointer() {
        checked("a.example.com", null);
        checked("b.example.com", null);
        tab().flush();
        tab().table.setRowSelectionInterval(0, 0);
        int y = tab().table.getRowHeight() + 1;
        tab().table.dispatchEvent(new java.awt.event.MouseEvent(tab().table, java.awt.event.MouseEvent.MOUSE_PRESSED, 0,
                java.awt.event.InputEvent.BUTTON3_DOWN_MASK, 5, y, 1, false, java.awt.event.MouseEvent.BUTTON3));
        assertEquals(List.of("b.example.com"), tab().table.selected().stream().map(HostResult::host).toList());
        tab().table.selectAll();
        tab().table.dispatchEvent(new java.awt.event.MouseEvent(tab().table, java.awt.event.MouseEvent.MOUSE_PRESSED, 0,
                java.awt.event.InputEvent.BUTTON3_DOWN_MASK, 5, 1, 1, false, java.awt.event.MouseEvent.BUTTON3));
        assertEquals(2, tab().table.getSelectedRowCount());
    }

    @Test
    void theNoticeSaysWhatIsSentUntilGotIt() {
        assertTrue(tab().noticePanel.isVisible());
        assertEquals(List.of(
                "Hirdman Radar sends the domains and host names you pick to the radar server and gets back counts only. "
                        + "Requests, responses, cookies and paths from your project stay in Burp.",
                "New in-scope hosts from traffic are sent only if you turn that on in Settings > Extensions > Hirdman Radar.",
                "For a project whose host names must not leave Burp, tick \"Private project\" at the bottom of this tab."),
                tab().noticeLines.stream().map(WrapText::getText).toList());
        tab().gotItButton.doClick();
        assertFalse(tab().noticePanel.isVisible());
        assertEquals(Map.of(RadarTab.NOTICE_SEEN, true), prefs);
        tab.close();
        tab = null;
        assertFalse(tab().noticePanel.isVisible());
    }

    void assertOpensSettings(javax.swing.AbstractButton link) throws Exception {
        assertEquals("Open settings", link.getText());
        int before = settingsOpened.size();
        link.doClick(0);
        // Burp is called later on the EDT, not from the click itself.
        drainEdt();
        assertEquals(before + 1, settingsOpened.size());
    }

    @Test
    void openSettingsLinksSitNextToTheTextsThatNameTheSettingsPath() throws Exception {
        // The traffic line of the notice.
        assertTrue(tab().noticeSettings.isVisible());
        assertSame(tab().gotItButton.getParent(), tab().noticeSettings.getParent());
        assertOpensSettings(tab().noticeSettings);
        // The out-of-scope hint.
        options.set(new Options(Options.DEFAULT_SERVER, true, false, Risk.LOW, true, false, true, 5, false));
        assertFalse(tab().scopeSettings.isVisible());
        checked("a.example.com", "high");
        selectAll();
        assertTrue(tab().scopeSettings.isVisible());
        assertOpensSettings(tab().scopeSettings);
        // The footer, by the version.
        assertSame(tab().versionLabel.getParent(), tab().footerSettings.getParent());
        assertOpensSettings(tab().footerSettings);
    }

    @Test
    void copyDiagnosticsIsInTheExportMenuAndOnTheVersion() {
        List<String> copied = new ArrayList<>();
        tab().clipboard = copied::add;
        checked("a.example.com", null);
        JMenuItem exportItem = null;
        for (Component c : tab().export.menu.getComponents()) {
            if (c instanceof JMenuItem i && i.getText().equals("Copy diagnostics")) {
                exportItem = i;
            }
        }
        assertTrue(exportItem != null, "no Copy diagnostics in the Export menu");
        exportItem.doClick(0);
        assertEquals(List.of("diag tls=true rows=1 jobs=0"), copied);
        assertSame(tab().versionMenu, tab().versionLabel.getComponentPopupMenu());
        tab().diagnosticsItem.doClick(0);
        assertEquals(2, copied.size());
    }

    @Test
    void theServerLineOffersSettingsForATlsOrServerUrlProblem() throws Exception {
        tab().server.check();
        drainEdt();
        assertFalse(tab().server.settingsLink.isVisible());
        radar.answer.set(pro.hirdman.radar.api.ApiException.unreachable(new java.io.IOException("refused")));
        tab().server.check();
        drainEdt();
        assertTrue(tab().server.settingsLink.isVisible());
        assertOpensSettings(tab().server.settingsLink);
        options.set(new Options("http://bad.example", true, false, Risk.LOW, true, false, true, 5, false));
        tab().server.check();
        drainEdt();
        assertTrue(tab().server.settingsLink.isVisible());
        options.set(Options.defaults());
        radar.answer.set(META);
        tab().server.check();
        drainEdt();
        assertFalse(tab().server.settingsLink.isVisible());
    }

    static final String OFF_LINE = "Private project: nothing is sent to the radar server.";

    @Test
    void theProjectSwitchIsInTheTabAndKeptInTheProject() throws Exception {
        assertEquals("Private project: send nothing to the radar server", tab().projectBox.getText());
        assertEquals("(?)", tab().projectHelp.getText());
        assertEquals(Boolean.TRUE, tab().projectHelp.getClientProperty("html.disable"));
        String tip = "For engagements where host names must not leave Burp. While ticked, this project sends nothing to "
                + "scan.hirdman.pro: no checks, no subdomain search, no traffic checks. Results already here stay. "
                + "Other projects are not affected.";
        assertEquals(tip, tab().projectBox.getToolTipText());
        assertEquals(tip, tab().projectHelp.getToolTipText());
        assertFalse(tab().projectBox.isSelected());
        drainEdt();
        int asked = radar.metaCalls.get();
        tab().projectBox.doClick(0);
        drainEdt();
        assertTrue(projectSwitch.off());
        assertEquals(Map.of("hirdman.radar.off", true), projectData);
        assertEquals(OFF_LINE, tab().server.label.getText());
        assertEquals(asked, radar.metaCalls.get());
        tab().projectBox.doClick(0);
        drainEdt();
        assertFalse(projectSwitch.off());
        assertEquals(Map.of("hirdman.radar.off", false), projectData);
        assertEquals(asked + 1, radar.metaCalls.get());
    }

    @Test
    void theTabsBoxFollowsTheSwitchWhenTheMenuBarTicksIt() throws Exception {
        drainEdt();
        int asked = radar.metaCalls.get();
        tab();
        projectSwitch.set(true);
        assertTrue(tab().projectBox.isSelected());
        assertEquals(OFF_LINE, tab().server.label.getText());
        projectSwitch.set(false);
        assertFalse(tab().projectBox.isSelected());
        assertEquals(asked + 1, radar.metaCalls.get(), "unticked, the server is asked again");
    }

    @Test
    void theMenuBarRunsTheTabsScopeCheckAndImport() throws Exception {
        scopeHosts.add("a.example.com");
        List<String> asked = new ArrayList<>();
        tab().confirm = q -> {
            asked.add(q);
            return false;
        };
        tab().checkInScopeHosts();
        drainEdt();
        assertEquals(1, walks);
        assertEquals(1, asked.size(), asked.toString());
        List<String> opened = new ArrayList<>();
        tab().export.openDialog = () -> {
            opened.add("import");
            return Optional.empty();
        };
        tab().importJson();
        assertEquals(List.of("import"), opened);
    }

    @Test
    void aPrivateProjectQueuesNothingFromTheFieldAndSaysWhyUnderIt() {
        projectSwitch.set(true);
        tab().message = m -> {
            throw new AssertionError("no window: " + m);
        };
        tab().domainField.setText("example.com");
        tab().domainField.postActionEvent();
        tab().checkButton.doClick(0);
        tab().findButton.doClick(0);
        assertTrue(queue.jobs().isEmpty());
        assertTrue(tab().domainHint.isVisible());
        assertEquals(RadarTab.PRIVATE_HINT, tab().domainHint.getText());
        projectSwitch.set(false);
        tab().findButton.doClick(0);
        assertFalse(tab().domainHint.isVisible());
        assertEquals(1, queue.jobs().size());
    }

    @Test
    void rowChecksInAPrivateProjectSayWhyInsteadOfQueueing() {
        checked("a.example.com", null);
        selectAll();
        projectSwitch.set(true);
        List<String> said = new ArrayList<>();
        tab().message = said::add;
        menuItem("Check selected hosts").doClick(0);
        menuItem("Check again").doClick(0);
        assertEquals(java.util.Collections.nCopies(2, ServerLine.OFF_FOR_PROJECT.text()), said);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void thePrivateTipNamesTheServerOfTheServerUrl() {
        tab().shown = () -> true;
        options.set(new Options("https://radar.example.org", true, false, Risk.LOW, true, false, true, 5, false));
        tab().tick();
        assertTrue(tab().projectBox.getToolTipText().contains("sends nothing to radar.example.org: no checks"),
                tab().projectBox.getToolTipText());
        options.set(new Options("http://bad", true, false, Risk.LOW, true, false, true, 5, false));
        tab().tick();
        assertTrue(tab().projectHelp.getToolTipText().contains("sends nothing to the radar server: no checks"),
                tab().projectHelp.getToolTipText());
    }

    @Test
    void aProjectSavedAsOffOpensWithTheSwitchTicked() {
        projectSwitch.set(true);
        assertTrue(tab().projectBox.isSelected());
    }

    @Test
    void domainAndFilterChoosersDriveTheTable() {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        tab().flush();
        assertEquals(List.of("All domains", "example.com", "other.org"),
                List.of(tab().domainBox.getItemAt(0), tab().domainBox.getItemAt(1), tab().domainBox.getItemAt(2)));
        assertEquals("example.com", tab().domainBox.getSelectedItem(), "the first real domain is shown at the start");
        tab().domainBox.setSelectedItem("other.org");
        assertEquals("other.org", tab().model.domain());
        tab().domainBox.setSelectedItem("example.com");
        tab().filterBox.setSelectedItem(ResultsFilter.WITH_LEAKS);
        assertEquals(1, tab().model.getRowCount());
        assertEquals(ResultsFilter.ALL, tab().filterBox.getItemAt(0));
    }

    @Test
    void jobsStripFollowsTheQueue() {
        assertFalse(tab().jobsScroll.isVisible());
        queue.submit(JobKind.FIND_SUBDOMAINS, "example.com", List.of(), false);
        tab().jobsChanged();
        tab().flush();
        assertTrue(tab().jobsScroll.isVisible());
        assertTrue(tab().jobsPanel.hasJobs());
    }

    @Test
    void theFooterShowsThePluginVersionBesideTheSiteLink() {
        assertEquals("Hirdman Radar " + pro.hirdman.radar.Version.current(), tab().versionLabel.getText());
        assertEquals("Plugin version. Right-click to copy diagnostics for a problem report.", tab().versionLabel.getToolTipText());
        assertEquals(Boolean.TRUE, tab().versionLabel.getClientProperty("html.disable"));
        assertSame(tab().link.getParent(), tab().versionLabel.getParent());
        assertTrue(tab().versionLabel.getFont().getSize2D() < javax.swing.UIManager.getFont("Label.font").getSize2D());
    }

    @Test
    void linkIsFocusableAndNamesTheSite() {
        assertEquals("hirdman.pro", tab().link.getText());
        assertTrue(tab().link.isFocusable());
        assertEquals(Boolean.TRUE, tab().link.getClientProperty("html.disable"));
    }

    @Test
    void timerRunsOnlyWhileTheTabIsInBurp() {
        assertFalse(tab().timer.isRunning());
        assertEquals(250, tab().timer.getDelay());
        tab().timer.start();
        tab().close();
        assertFalse(tab().timer.isRunning());
    }

    @Test
    void aPastedUrlBecomesItsDomain() {
        tab().domainField.setText(" https://User@VPN.Example.com:8443/login?next=/#top ");
        tab().checkButton.doClick(0);
        assertEquals("vpn.example.com", queue.jobs().get(0).domain());
        assertEquals("vpn.example.com", tab().domainField.getText());
        tab().domainField.setText("*.example.com");
        tab().findButton.doClick(0);
        assertEquals("example.com", queue.jobs().get(1).domain());
    }

    @Test
    void anAddressOrJunkInTheDomainFieldQueuesNothingAndSaysWhyUnderIt() {
        tab().message = m -> {
            throw new AssertionError("no window for a typo: " + m);
        };
        assertFalse(tab().domainHint.isVisible());
        for (String bad : List.of("10.0.0.1", "https://10.0.0.1/x", "<b>x</b>", "localhost", "http://")) {
            tab().domainField.setText(bad);
            tab().checkButton.doClick(0);
            assertEquals(RadarTab.NOT_A_DOMAIN, tab().domainHint.getText());
            assertTrue(tab().domainHint.isVisible());
        }
        assertTrue(queue.jobs().isEmpty());
        assertEquals("http://", tab().domainField.getText());
        tab().domainField.setText("example.com");
        tab().findButton.doClick(0);
        assertFalse(tab().domainHint.isVisible());
        assertEquals(1, queue.jobs().size());
    }

    @Test
    void revealShowsTheDomainOfTheFirstKnownHostAndSelectsItsRows() throws Exception {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 1, true,
                List.of(new Finding("k", "high", "tentative", "Leak", "", "", ""))), Instant.EPOCH);
        tab().flush();
        tab().filterBox.setSelectedItem(ResultsFilter.WITH_LEAKS);
        tab().reveal(List.of("10.0.0.1", "unknown.example.net", "X.other.org", "a.example.com"));
        assertEquals("other.org", tab().model.domain());
        assertEquals("other.org", tab().domainBox.getSelectedItem());
        assertEquals(ResultsFilter.WITH_LEAKS, tab().filterBox.getSelectedItem());
        assertEquals(List.of("x.other.org"), tab().table.selectedHosts());
        tab().reveal(List.of("b.example.com"));
        assertEquals("example.com", tab().model.domain());
        assertEquals(ResultsFilter.ALL, tab().filterBox.getSelectedItem());
        assertEquals(List.of("b.example.com"), tab().table.selectedHosts());
        tab().reveal(List.of("nothing.example.net"));
        assertEquals(List.of("b.example.com"), tab().table.selectedHosts());
    }

    @Test
    void revealClearsASearchThatHidesTheHostAndKeepsTheFilter() {
        checked("vpn.example.com", "high");
        checked("mail.example.com", "high");
        tab().flush();
        tab().filterBox.setSelectedItem(ResultsFilter.WITH_LEAKS);
        tab().searchField.setText("vpn");
        tab().reveal(List.of("mail.example.com"));
        assertEquals("", tab().searchField.getText());
        assertEquals(ResultsFilter.WITH_LEAKS, tab().filterBox.getSelectedItem());
        assertEquals(List.of("mail.example.com"), tab().table.selectedHosts());
    }

    @Test
    void revealKeepsASearchThatShowsTheHost() {
        checked("vpn.example.com", "high");
        checked("mail.example.com", null);
        tab().flush();
        tab().searchField.setText("vpn");
        tab().reveal(List.of("vpn.example.com"));
        assertEquals("vpn", tab().searchField.getText());
        assertEquals(List.of("vpn.example.com"), tab().table.selectedHosts());
    }

    @Test
    void theServerLineKeepsTryAgainInView() {
        java.awt.Container line = tab().server.label.getParent();
        java.awt.BorderLayout layout = (java.awt.BorderLayout) line.getLayout();
        assertTrue(layout.getLayoutComponent(java.awt.BorderLayout.WEST) == tab().server.tryAgainButton);
        assertTrue(layout.getLayoutComponent(java.awt.BorderLayout.CENTER) == tab().server.label);
    }

    @Test
    void anEmptyTableSaysWhy() {
        ResultsFilter all = ResultsFilter.ALL;
        assertEquals(null, RadarTab.emptyText("example.com", all, 3, 3, true, true));
        assertEquals(RadarTab.EMPTY, RadarTab.emptyText(null, all, 0, 0, false, false));
        assertEquals(RadarTab.EMPTY, RadarTab.emptyText("example.com", all, 0, 0, false, false));
        assertEquals(RadarTab.WORKING, RadarTab.emptyText(null, all, 0, 0, false, true));
        assertEquals("Results for example.com appear here as hosts are checked.",
                RadarTab.emptyText("example.com", all, 0, 0, true, true));
        assertEquals("No hosts match \"Check failed\". 9 hosts in total.",
                RadarTab.emptyText("example.com", ResultsFilter.FAILED, 0, 9, true, true));
        assertEquals("No hosts match \"With leaks\". 1 host in total.",
                RadarTab.emptyText("example.com", ResultsFilter.WITH_LEAKS, 0, 1, true, false));
        assertEquals("No results for example.com.", RadarTab.emptyText("example.com", all, 0, 0, true, false));
        tab().flush();
        assertEquals(RadarTab.EMPTY, tab().emptyLabel.getText());
        assertFalse(tab().showAllButton.isVisible());
    }

    @Test
    void aFilterThatHidesEveryRowSaysSoAndShowAllClearsIt() {
        checked("a.example.com", null);
        checked("b.example.com", null);
        tab().flush();
        assertFalse(tab().emptyCard.isVisible());
        tab().filterBox.setSelectedItem(ResultsFilter.WITH_LEAKS);
        assertTrue(tab().emptyCard.isVisible());
        assertEquals("No hosts match \"With leaks\". 2 hosts in total.", tab().emptyLabel.getText());
        assertTrue(tab().showAllButton.isVisible());
        tab().showAllButton.doClick(0);
        assertEquals(ResultsFilter.ALL, tab().filterBox.getSelectedItem());
        assertFalse(tab().emptyCard.isVisible());
    }

    @Test
    void aDomainWithoutRowsYetSaysTheyAreOnTheWay() throws Exception {
        checked("a.example.com", null);
        hold = new java.util.concurrent.CountDownLatch(1);
        try {
            tab().domainField.setText("other.org");
            tab().checkButton.doClick(0);
            tab().flush();
            assertTrue(tab().emptyCard.isVisible());
            assertEquals("Results for other.org appear here as hosts are checked.", tab().emptyLabel.getText());
            assertFalse(tab().showAllButton.isVisible());
        } finally {
            hold.countDown();
        }
    }

    @Test
    void aHostInTheFieldOffersItsDomainInstead() throws Exception {
        hold = new java.util.concurrent.CountDownLatch(1);
        try {
            tab().domainField.setText("https://www.example.co.uk/login");
            tab().checkButton.doClick(0);
            assertEquals("www.example.co.uk", queue.jobs().get(0).domain());
            assertTrue(tab().domainHint.isVisible());
            assertEquals("www.example.co.uk is a host. Scan example.co.uk instead?", tab().domainHint.getText());
            assertTrue(tab().hintButton.isVisible());
            assertEquals("Scan example.co.uk", tab().hintButton.getText());
            tab().hintButton.doClick(0);
            List<Job> jobs = queue.jobs();
            assertEquals(pro.hirdman.radar.jobs.JobState.CANCELLED, jobs.get(0).state());
            assertEquals(JobKind.FIND_AND_CHECK, jobs.get(1).kind());
            assertEquals("example.co.uk", jobs.get(1).domain());
            assertEquals("example.co.uk", tab().domainField.getText());
            assertFalse(tab().domainHint.isVisible());
            assertFalse(tab().hintButton.isVisible());
        } finally {
            hold.countDown();
        }
    }

    @Test
    void anInternalNameQueuesNothingAndSaysWhy() {
        for (String name : List.of("corp.local", "jira.internal", "nas.home.arpa", "srv01.corp")) {
            tab().domainField.setText(name);
            tab().findButton.doClick(0);
            assertEquals(name + " is an internal name; the server cannot check it.", tab().domainHint.getText());
            assertTrue(tab().domainHint.isVisible());
            assertFalse(tab().hintButton.isVisible());
        }
        assertTrue(queue.jobs().isEmpty());
    }

    void press(int key, int modifiers) {
        Object name = tab().table.getInputMap().get(javax.swing.KeyStroke.getKeyStroke(key, modifiers));
        assertTrue(name != null, "no binding for " + KeyEvent.getKeyText(key));
        tab().table.getActionMap().get(name).actionPerformed(new java.awt.event.ActionEvent(tab().table, 0, ""));
    }

    @Test
    void theShortcutCopiesTheSelectedHostNames() {
        checked("a.example.com", null);
        checked("b.example.com", null);
        tab().flush();
        List<String> copied = new ArrayList<>();
        tab().clipboard = copied::add;
        tab().table.setRowSelectionInterval(0, 1);
        press(KeyEvent.VK_C, RadarTab.shortcutMask());
        assertEquals(List.of("a.example.com\nb.example.com"), copied);
        assertEquals(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_C, RadarTab.shortcutMask()),
                menuItem("Copy hosts").getAccelerator());
        assertEquals(javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_DELETE, 0), menuItem("Remove from results").getAccelerator());
    }

    @Test
    void deleteRemovesOneRowAtOnceAndAsksBeforeSeveral() {
        checked("a.example.com", null);
        checked("b.example.com", null);
        checked("c.example.com", null);
        tab().flush();
        List<String> asked = new ArrayList<>();
        AtomicReference<Boolean> agree = new AtomicReference<>(false);
        tab().confirmRemove = q -> {
            asked.add(q);
            return agree.get();
        };
        tab().table.setRowSelectionInterval(0, 0);
        press(KeyEvent.VK_DELETE, 0);
        assertTrue(store.host("a.example.com").isEmpty());
        assertTrue(asked.isEmpty());
        tab().flush();
        tab().table.setRowSelectionInterval(0, 1);
        press(KeyEvent.VK_BACK_SPACE, 0);
        assertEquals(List.of("Remove 2 hosts from the results?"), asked);
        assertEquals(2, store.all().size());
        menuItem("Remove from results").doClick(0);
        assertEquals(2, asked.size());
        assertEquals(2, store.all().size());
        agree.set(true);
        menuItem("Remove from results").doClick(0);
        assertTrue(store.all().isEmpty());
    }

    void scannedWithRest(int rest) {
        store.apply("example.com", new Check(false, "example.com", 0, 0, 0, 0, 0, true, List.of()), Instant.now());
        store.found("example.com", IntStream.range(0, rest).mapToObj(i -> "r" + i + ".example.com").toList());
    }

    @Test
    void uncheckedSubdomainsOfAScannedDomainGetALineAndAButton() throws Exception {
        tab().confirm = q -> {
            throw new AssertionError("no question for a few hosts: " + q);
        };
        assertFalse(tab().restPanel.isVisible());
        scannedWithRest(2);
        tab().flush();
        assertTrue(tab().restPanel.isVisible());
        assertEquals("2 subdomains of example.com are not checked yet.", tab().restLabel.getText());
        assertEquals("Check them", tab().restButton.getText());
        tab().restButton.doClick(0);
        drainEdt();
        assertEquals(List.of(JobKind.CHECK_HOSTS), queue.jobs().stream().map(Job::kind).toList());
        assertEquals(List.of("r0.example.com", "r1.example.com"), queue.jobs().get(0).hosts());
        assertEquals(0, radar.metaCalls.get());
    }

    @Test
    void manyUncheckedSubdomainsAskWithTheHourlyLimit() throws Exception {
        scannedWithRest(60);
        tab().flush();
        radar.answer.set(new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300, 120), META.notes()));
        List<String> asked = new ArrayList<>();
        tab().confirm = q -> {
            asked.add(q);
            return false;
        };
        tab().restButton.doClick(0);
        drainEdt();
        assertEquals(List.of("Check 60 subdomains of example.com that are not checked yet? Your address can check 120 more"
                + " hosts this hour."), asked);
        assertTrue(queue.jobs().isEmpty());
        assertTrue(tab().restButton.isEnabled());
    }

    @Test
    void foundSubdomainsOfAnUnscannedDomainGetNoLine() {
        store.found("example.com", List.of("a.example.com"));
        tab().flush();
        assertFalse(tab().restPanel.isVisible());
    }

    @Test
    void checkThemSendsNothingInAPrivateProject() throws Exception {
        scannedWithRest(2);
        tab().flush();
        Options d = Options.defaults();
        options.set(new Options(d.serverUrl(), true, true, Risk.LOW, true, false, true, 5, false, true));
        List<String> said = new ArrayList<>();
        tab().message = said::add;
        tab().restButton.doClick(0);
        drainEdt();
        assertEquals(List.of(ServerLine.OFF_FOR_PROJECT.text()), said);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void rescanStaysTickedWhenTheClickJoinsAJobThatUsesTheSavedScan() throws Exception {
        hold = new java.util.concurrent.CountDownLatch(1);
        try {
            tab().domainField.setText("example.com");
            tab().checkButton.doClick(0);
            tab().rescanBox.setSelected(true);
            tab().checkButton.doClick(0);
            assertEquals(1, queue.jobs().size());
            assertTrue(tab().rescanBox.isSelected(), "the second click joined a job that does not rescan");
        } finally {
            hold.countDown();
        }
    }

    @Test
    void tickingPrivateEndsTheWaitOfARetryingJobAtOnce() throws Exception {
        hold = new java.util.concurrent.CountDownLatch(1);
        try {
            tab().domainField.setText("example.com");
            tab().checkButton.doClick(0);
            Job j = queue.jobs().get(0);
            pro.hirdman.radar.jobs.TestJobs.update(j, pro.hirdman.radar.jobs.JobState.RETRYING, "Server busy. Next try in 30 min.");
            java.util.concurrent.CompletableFuture<Void> waited = java.util.concurrent.CompletableFuture.runAsync(() -> {
                try {
                    pro.hirdman.radar.jobs.TestJobs.pause(j, java.time.Duration.ofSeconds(30));
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            });
            tab().projectBox.doClick(0);
            waited.get(5, java.util.concurrent.TimeUnit.SECONDS);
        } finally {
            hold.countDown();
        }
    }

    @Test
    void aFailingSaveShowsBesideTheServerLineUntilItWorksAgain() {
        assertFalse(tab().savingWarning.isVisible());
        tab().showSaving(true);
        assertTrue(tab().savingWarning.isVisible());
        assertEquals("Results are not being saved to the project", tab().savingWarning.getText());
        assertSame(tab().server.tlsWarning.getParent(), tab().savingWarning.getParent(), "next to the server line");
        tab().showSaving(false);
        assertFalse(tab().savingWarning.isVisible());
    }

    @Test
    void whileBurpsTasksArePausedTheTabSaysAutomaticChecksWait() {
        assertFalse(tab().autoWait.isVisible());
        tab().showAutoWait(true);
        assertTrue(tab().autoWait.isVisible());
        assertEquals("Automatic checks wait while Burp's tasks are paused", tab().autoWait.getText());
        assertSame(tab().server.tlsWarning.getParent(), tab().autoWait.getParent(), "next to the server line");
        tab().showAutoWait(false);
        assertFalse(tab().autoWait.isVisible());
    }

    @Test
    void whileSavedResultsLoadTheTabSaysSo() {
        assertFalse(tab().loadNote.isVisible());
        tab().showLoad(true, false);
        tab().flush();
        assertTrue(tab().loadNote.isVisible());
        assertEquals("Loading saved results...", tab().loadNote.getText());
        assertEquals("Loading saved results...", tab().emptyLabel.getText(), "the empty table does not say there are no results");
        tab().showLoad(false, false);
        tab().flush();
        assertFalse(tab().loadNote.isVisible());
        assertEquals(RadarTab.EMPTY, tab().emptyLabel.getText());
    }

    @Test
    void aLoadThatFailedIsShownBesideTheServerLine() {
        tab().showLoad(false, true);
        assertTrue(tab().loadNote.isVisible());
        assertEquals("Saved results could not be loaded. Details are in the extension's Errors tab.", tab().loadNote.getText());
        assertSame(tab().savingWarning.getParent(), tab().loadNote.getParent());
    }

    void restWithPriorities(int rest) {
        store.apply("example.com", new Check(false, "example.com", 0, 0, 0, 0, 0, true, List.of()), Instant.now());
        List<String> hosts = IntStream.range(0, rest).mapToObj(i -> "r" + i + ".example.com").toList();
        store.found("example.com", hosts, Map.of("r7.example.com", 3, "r9.example.com", 3, "r8.example.com", 2));
    }

    void knownLimits(int hostsLeft) throws Exception {
        gate.passed(java.net.URI.create("https://scan.hirdman.pro"),
                new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300, hostsLeft), META.notes()));
        drainEdt();
    }

    @Test
    void findAndCheckEstimatesTheCostOnlyWhenTheSubdomainCountIsKnown() throws Exception {
        tab().domainField.setText("example.com");
        assertEquals(RadarTab.CHECK_TIP, tab().checkButton.getToolTipText());
        store.found("example.com", List.of("a.example.com", "b.example.com", "c.example.com"));
        fresh("d.example.com");
        tab().domainField.setText("Example.com ");
        // The limits are not known yet.
        assertEquals(RadarTab.CHECK_TIP, tab().checkButton.getToolTipText());
        knownLimits(240);
        // The host checked in the last 24 h is not sent again.
        assertEquals(RadarTab.CHECK_TIP + " Estimate: up to 3 hosts of the 240 left this hour.", tab().checkButton.getToolTipText());
        tab().rescanBox.doClick(0);
        assertEquals(RadarTab.CHECK_TIP + " Estimate: up to 4 hosts of the 240 left this hour.", tab().checkButton.getToolTipText());
        tab().domainField.setText("other.org");
        assertEquals(RadarTab.CHECK_TIP, tab().checkButton.getToolTipText());
    }

    @Test
    void theEstimateIsNotRecomputedOnRefreshesOfOtherDomains() throws Exception {
        knownLimits(240);
        store.found("example.com", List.of("a.example.com", "b.example.com"));
        tab().domainField.setText("example.com");
        tab().flush();
        int base = tab().estimates;
        assertEquals(RadarTab.CHECK_TIP + " Estimate: up to 2 hosts of the 240 left this hour.", tab().checkButton.getToolTipText());
        store.found("other.org", List.of("x.other.org"));
        tab().flush();
        tab().flush();
        assertEquals(base, tab().estimates);
        store.found("example.com", List.of("c.example.com"));
        tab().flush();
        assertEquals(base + 1, tab().estimates);
        assertEquals(RadarTab.CHECK_TIP + " Estimate: up to 3 hosts of the 240 left this hour.", tab().checkButton.getToolTipText());
        tab().flush();
        assertEquals(base + 1, tab().estimates);
    }

    @Test
    void aLargeRestOffersTheMostImportantWithTheCountTheHourAllows() throws Exception {
        restWithPriorities(60);
        tab().flush();
        assertFalse(tab().importantButton.isVisible(), "the limits are not known yet");
        knownLimits(40);
        assertTrue(tab().importantButton.isVisible());
        assertEquals("Check the 40 most important", tab().importantButton.getText());
        radar.answer.set(new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300, 30), META.notes()));
        tab().importantButton.doClick(0);
        drainEdt();
        List<String> sent = queue.jobs().get(0).hosts();
        assertEquals(30, sent.size(), "the limits are asked afresh");
        assertEquals(List.of("r7.example.com", "r9.example.com", "r8.example.com"), sent.subList(0, 3));
        assertTrue(tab().importantButton.isEnabled());
    }

    @Test
    void theMostImportantIsNotOfferedWhenAllTheRestFitTheHour() throws Exception {
        restWithPriorities(20);
        tab().flush();
        knownLimits(40);
        assertFalse(tab().importantButton.isVisible());
        knownLimits(0);
        assertFalse(tab().importantButton.isVisible(), "no hosts left: nothing to offer");
    }

    @Test
    void theMostImportantSaysSoWhenTheHourIsUsedUp() throws Exception {
        restWithPriorities(60);
        tab().flush();
        knownLimits(10);
        List<String> said = new ArrayList<>();
        tab().message = said::add;
        radar.answer.set(new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300, 0), META.notes()));
        tab().importantButton.doClick(0);
        drainEdt();
        assertEquals(List.of(RestCheck.NONE_LEFT), said);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void theMostImportantSendsNothingInAPrivateProject() throws Exception {
        restWithPriorities(60);
        tab().flush();
        knownLimits(10);
        Options d = Options.defaults();
        options.set(new Options(d.serverUrl(), true, true, Risk.LOW, true, false, true, 5, false, true));
        List<String> said = new ArrayList<>();
        tab().message = said::add;
        tab().importantButton.doClick(0);
        drainEdt();
        assertEquals(List.of(ServerLine.OFF_FOR_PROJECT.text()), said);
        assertTrue(queue.jobs().isEmpty());
        assertEquals(0, radar.metaCalls.get());
    }

    @Test
    void theMenuChecksTheMostImportantOfTheSelectedHostsNotCheckedYet() throws Exception {
        restWithPriorities(60);
        tab().flush();
        knownLimits(5);
        selectAll();
        JMenuItem item = menuItem("Check the 5 most important");
        assertTrue(item.isEnabled());
        radar.answer.set(new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300, 5), META.notes()));
        item.doClick(0);
        drainEdt();
        assertEquals(List.of("r7.example.com", "r9.example.com", "r8.example.com"), queue.jobs().get(0).hosts().subList(0, 3));
        assertEquals(5, queue.jobs().get(0).hosts().size());
    }

    @Test
    void theMenuItemIsOffWhenAllSelectedHostsWouldGoAnyway() throws Exception {
        restWithPriorities(40);
        tab().flush();
        knownLimits(80);
        selectAll();
        assertFalse(menuItem("Check the most important").isEnabled());
    }

    @Test
    void theCardOfTheDomainOnScreenShowsAboveTheTable() {
        store.apply("example.com", new Check(true, "example.com", 0, 0, 0, 0, 0, true, List.of()), Instant.now());
        tab().flush();
        assertFalse(tab().cardLabel.isVisible());
        store.card("example.com", new pro.hirdman.radar.model.DomainCard(120L, 45L, "high", 612, 400));
        tab().flush();
        assertTrue(tab().cardLabel.isVisible());
        assertEquals("example.com: 120 emails and 45 URLs in breached databases, risk High. 612 subdomains found, 400 checked.",
                tab().cardLabel.getText());
        store.remove(List.of("example.com"));
        tab().flush();
        assertFalse(tab().cardLabel.isVisible());
    }

    @Test
    void showSavedScanQueuesASavedScanJobAndNeverRescans() {
        tab().domainField.setText(" Example.com ");
        tab().rescanBox.setSelected(true);
        tab().savedButton.doClick(0);
        Job j = queue.jobs().get(0);
        assertEquals(JobKind.SAVED_SCAN, j.kind());
        assertEquals("example.com", j.domain());
        assertFalse(j.rescan());
        assertEquals("example.com", tab().model.domain());
        assertEquals("Show saved scan (free)", tab().savedButton.getText());
        assertTrue(tab().savedButton.getToolTipText().contains("no hosts from your hourly limit"));
        assertTrue(tab().rescanBox.isSelected(), "Rescan is for a check, not for a saved scan");
    }

    @Test
    void showSavedScanIsNotCalledByTypingOrByTheOtherButtons() {
        tab().domainField.setText("example.com");
        tab().checkButton.doClick(0);
        tab().findButton.doClick(0);
        assertEquals(List.of(JobKind.FIND_AND_CHECK, JobKind.FIND_SUBDOMAINS), queue.jobs().stream().map(Job::kind).toList());
    }

    @Test
    void showSavedScanSendsNothingInAPrivateProject() {
        Options d = Options.defaults();
        options.set(new Options(d.serverUrl(), true, true, Risk.LOW, true, false, true, 5, false, true));
        tab().domainField.setText("example.com");
        tab().savedButton.doClick(0);
        assertTrue(queue.jobs().isEmpty());
        assertEquals(RadarTab.PRIVATE_HINT, tab().domainHint.getText());
    }

    @Test
    void theFreshCheckOfASavedScanQueuesTheNormalCheck() {
        tab().doneLine.onFresh.accept("example.com");
        Job j = queue.jobs().get(0);
        assertEquals(JobKind.FIND_AND_CHECK, j.kind());
        assertEquals("example.com", j.domain());
        assertFalse(j.rescan());
    }

    @Test
    void theDoneLineShowsLoginPagesWithLeaksOnTheDomainAndTheFilter() {
        checked("a.example.com", "high");
        store.noteLogin("a.example.com", new pro.hirdman.radar.model.LoginPage(pro.hirdman.radar.model.LoginPage.Kind.PASSWORD_FORM,
                "Password form", "/login"));
        tab().doneLine.onShowLogins.accept("example.com");
        assertEquals(ResultsFilter.LOGIN_WITH_LEAKS, tab().filterBox.getSelectedItem());
        assertEquals(ResultsFilter.LOGIN_WITH_LEAKS, tab().model.filter());
        assertEquals("example.com", tab().model.domain());
    }

    @Test
    void theDoneLineLoginLinkClearsAStaleSearch() {
        checked("a.example.com", "high");
        store.noteLogin("a.example.com", new pro.hirdman.radar.model.LoginPage(pro.hirdman.radar.model.LoginPage.Kind.PASSWORD_FORM,
                "Password form", "/login"));
        tab().flush();
        tab().searchField.setText("vpn");
        tab().doneLine.onShowLogins.accept("example.com");
        assertEquals("", tab().searchField.getText());
        assertEquals(List.of("a.example.com"), shownHosts());
    }

    @Test
    void theDoneLineChecksTheMostImportantAskedAfreshAndOnlyWhenAllFit() throws Exception {
        restWithPriorities(20);
        tab().flush();
        assertEquals(0, tab().doneLine.allowed.applyAsInt(20), "the limits are not known yet");
        knownLimits(40);
        assertEquals(20, tab().doneLine.allowed.applyAsInt(20));
        assertEquals(40, tab().doneLine.allowed.applyAsInt(60), "only 40 of 60 fit: the link is not offered");
        radar.answer.set(new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300, 40), META.notes()));
        tab().doneLine.onCheckImportant.accept("example.com", 20);
        drainEdt();
        Job j = queue.jobs().get(0);
        assertEquals(JobKind.CHECK_HOSTS, j.kind());
        assertEquals(20, j.hosts().size());
        assertEquals(List.of("r7.example.com", "r9.example.com", "r8.example.com"), j.hosts().subList(0, 3));
    }

    @Test
    void theDoneLineChecksNothingInAPrivateProjectAndAsksBeforeManyHosts() throws Exception {
        restWithPriorities(60);
        tab().flush();
        knownLimits(60);
        radar.answer.set(new Meta(1, "0.1.0", "anonymous", new Meta.Limits(100, 1.5, 300, 60), META.notes()));
        List<String> asked = new ArrayList<>();
        tab().confirm = q -> {
            asked.add(q);
            return false;
        };
        tab().doneLine.onCheckImportant.accept("example.com", 60);
        drainEdt();
        assertEquals(1, asked.size(), "more than 50 hosts wait for the question");
        assertTrue(queue.jobs().isEmpty());
        Options d = Options.defaults();
        options.set(new Options(d.serverUrl(), true, true, Risk.LOW, true, false, true, 5, false, true));
        List<String> said = new ArrayList<>();
        tab().message = said::add;
        tab().doneLine.onCheckImportant.accept("example.com", 60);
        drainEdt();
        assertEquals(List.of(ServerLine.OFF_FOR_PROJECT.text()), said);
        assertEquals(1, asked.size());
    }

    @Test
    void theDoneLineFindAgainQueuesNothingAndTicksRescan() {
        checked("a.example.com", "high");
        assertFalse(tab().rescanBox.isSelected());
        tab().doneLine.onRetry.accept("example.com");
        assertTrue(queue.jobs().isEmpty());
        assertTrue(tab().rescanBox.isSelected());
        assertEquals("example.com", tab().model.domain());
    }

    @Test
    void theDoneLineSendsNoMoreThanTheHostsItOffered() throws Exception {
        restWithPriorities(20);
        tab().flush();
        knownLimits(40);
        radar.answer.set(new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300, 40), META.notes()));
        tab().doneLine.onCheckImportant.accept("example.com", 5);
        drainEdt();
        assertEquals(5, queue.jobs().get(0).hosts().size());
    }

    @Test
    void theFreshCheckIsRefusedInAPrivateProject() {
        Options d = Options.defaults();
        options.set(new Options(d.serverUrl(), true, true, Risk.LOW, true, false, true, 5, false, true));
        List<String> said = new ArrayList<>();
        tab().message = said::add;
        tab().doneLine.onFresh.accept("example.com");
        assertTrue(queue.jobs().isEmpty());
        assertEquals(List.of(ServerLine.OFF_FOR_PROJECT.text()), said);
    }

    @Test
    void professionalShowsTheBurpIssuesColumnAndFilter() {
        tab().setHostMarks(new ResultsTableModelTest.Marks());
        assertEquals(16, tab().table.getColumnCount());
        assertTrue(filterNames().contains("Leaks + Burp findings"));
        assertTrue(filterNames().contains("Leaks, no traffic yet"));
    }

    @Test
    void communityHidesTheBurpIssuesColumnAndFilterButKeepsTraffic() {
        tab().setHostMarks(HostMarks.NONE);
        assertEquals(15, tab().table.getColumnCount());
        assertFalse(filterNames().contains("Leaks + Burp findings"));
        assertTrue(filterNames().contains("Leaks, no traffic yet"));
    }

    @Test
    void aNewMarkShowsOnTheNextFlush() {
        checked("a.example.com", "high");
        ResultsTableModelTest.Marks marks = new ResultsTableModelTest.Marks();
        tab().setHostMarks(marks);
        tab().flush();
        assertEquals("", tab().model.getValueAt(0, ResultsTableModel.TRAFFIC));
        marks.traffic.put("a.example.com", false);
        tab().marksChanged();
        tab().flush();
        assertEquals("no", tab().model.getValueAt(0, ResultsTableModel.TRAFFIC));
    }

    /** Counts how often the table reads a host's marks, which it does when it makes rows of the shown domain. */
    static final class CountingMarks implements HostMarks {
        int reads;

        @Override
        public boolean hasBurpIssues() {
            return true;
        }

        @Override
        public int burpIssues(String host) {
            reads++;
            return -1;
        }

        @Override
        public Boolean traffic(String host) {
            return null;
        }

        @Override
        public void shown(String domain) {
            // Not needed.
        }
    }

    @Test
    void aChangeInAnotherDomainDoesNotRefreshTheShownRows() {
        checked("a.example.com", "high");
        tab().shown = () -> true;
        CountingMarks marks = new CountingMarks();
        tab().setHostMarks(marks);
        tab().flush();
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 1, true, List.of()), Instant.EPOCH);
        // The new domain joins the list: one flush.
        tab().tick();
        int afterNew = marks.reads;
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 2, true, List.of()), Instant.EPOCH);
        tab().tick();
        assertEquals(afterNew, marks.reads, "a known domain's change leaves the shown rows alone");
        checked("b.example.com", "high");
        tab().tick();
        assertTrue(marks.reads > afterNew, "a change of the shown domain refreshes");
    }

    @Test
    void aMarkChangeStillRefreshesTheShownRows() {
        checked("a.example.com", "high");
        tab().shown = () -> true;
        CountingMarks marks = new CountingMarks();
        tab().setHostMarks(marks);
        tab().flush();
        int before = marks.reads;
        tab().marksChanged();
        tab().tick();
        assertTrue(marks.reads > before);
    }

    @Test
    void rowsRestoredFromTheProjectShowAfterTheLoad() {
        tab().shown = () -> true;
        store.restore(List.of(new pro.hirdman.radar.model.HostResult("a.example.com", "example.com", pro.hirdman.radar.model.HostStatus.CHECKED,
                0, 0, 0, 0, List.of(), Instant.EPOCH, List.of(), null, false, null, false, null)));
        tab().showLoad(false, false);
        assertEquals(1, tab().model.getRowCount());
    }

    private List<String> filterNames() {
        List<String> names = new java.util.ArrayList<>();
        for (int i = 0; i < tab().filterBox.getItemCount(); i++) {
            names.add(tab().filterBox.getItemAt(i).toString());
        }
        return names;
    }

    void oldChecks(int n) {
        for (int i = 0; i < n; i++) {
            store.apply("example.com", new Check(false, "o" + i + ".example.com", 0, 0, 0, 0, 1, true, List.of()), Instant.EPOCH);
        }
        store.apply("example.com", new Check(false, "new.example.com", 0, 0, 0, 0, 1, true, List.of()), Instant.now());
    }

    @Test
    void checkAgainIsOfferedOnlyWhileTheStaleFilterShowsRows() throws Exception {
        oldChecks(2);
        tab().flush();
        assertFalse(tab().staleButton.isVisible());
        tab().filterBox.setSelectedItem(ResultsFilter.STALE);
        assertTrue(tab().staleButton.isVisible());
        assertEquals("Check again (2)", tab().staleButton.getText());
        tab().searchField.setText("o1");
        assertEquals("Check again (1)", tab().staleButton.getText());
        tab().searchField.setText("");
        tab().filterBox.setSelectedItem(ResultsFilter.ALL);
        assertFalse(tab().staleButton.isVisible());
    }

    @Test
    void checkAgainHidesWhenTheFilterChangesButTheRowsDoNot() throws Exception {
        store.apply("example.com", new Check(false, "o.example.com", 0, 0, 0, 0, 1, true, List.of()), Instant.EPOCH);
        tab().flush();
        tab().filterBox.setSelectedItem(ResultsFilter.STALE);
        assertTrue(tab().staleButton.isVisible());
        tab().filterBox.setSelectedItem(ResultsFilter.ALL);
        assertFalse(tab().staleButton.isVisible());
    }

    @Test
    void checkAgainSendsAFewOldHostsAtOnceAndNotTheFreshOnes() throws Exception {
        tab().confirm = q -> {
            throw new AssertionError("no question for a few hosts: " + q);
        };
        oldChecks(2);
        tab().flush();
        tab().filterBox.setSelectedItem(ResultsFilter.STALE);
        tab().staleButton.doClick(0);
        drainEdt();
        assertEquals(List.of(JobKind.CHECK_HOSTS), queue.jobs().stream().map(Job::kind).toList());
        assertEquals(List.of("o0.example.com", "o1.example.com"), queue.jobs().get(0).hosts().stream().sorted().toList());
        assertEquals(0, radar.metaCalls.get());
    }

    @Test
    void checkAgainOfManyHostsAsksWithTheHostsLeftThisHour() throws Exception {
        oldChecks(60);
        tab().flush();
        tab().filterBox.setSelectedItem(ResultsFilter.STALE);
        radar.answer.set(new Meta(1, "0.1.0", "anonymous", new Meta.Limits(50, 1.5, 300, 120), META.notes()));
        List<String> asked = new ArrayList<>();
        tab().confirm = q -> {
            asked.add(q);
            return false;
        };
        tab().staleButton.doClick(0);
        drainEdt();
        assertEquals(List.of("Check 60 hosts again? Their last check is more than 7 days old. Your address can check 120 more"
                + " hosts this hour."), asked);
        assertTrue(queue.jobs().isEmpty());
        assertTrue(tab().staleButton.isEnabled());
        tab().confirm = q -> true;
        tab().staleButton.doClick(0);
        drainEdt();
        assertEquals(60, queue.jobs().get(0).hosts().size());
    }

    @Test
    void checkAgainSendsNothingInAPrivateProject() throws Exception {
        oldChecks(2);
        tab().flush();
        tab().filterBox.setSelectedItem(ResultsFilter.STALE);
        Options d = Options.defaults();
        options.set(new Options(d.serverUrl(), true, true, Risk.LOW, true, false, true, 5, false, true));
        List<String> said = new ArrayList<>();
        tab().message = said::add;
        tab().staleButton.doClick(0);
        drainEdt();
        assertEquals(List.of(ServerLine.OFF_FOR_PROJECT.text()), said);
        assertTrue(queue.jobs().isEmpty());
        assertEquals(0, radar.metaCalls.get());
    }

    List<String> shownHosts() {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < tab().table.getRowCount(); i++) {
            out.add((String) tab().table.getValueAt(i, ResultsTableModel.HOST));
        }
        return out;
    }

    @Test
    void theSearchFieldNarrowsTheRowsAsTheUserTypes() {
        checked("vpn.example.com", "high");
        checked("mail.example.com", null);
        tab().flush();
        assertEquals(2, tab().table.getRowCount());
        tab().searchField.setText("vpn");
        assertEquals(List.of("vpn.example.com"), shownHosts());
        tab().searchField.setText("stealer>5 host:mail");
        assertEquals(0, tab().table.getRowCount());
        tab().searchField.setText("");
        assertEquals(2, tab().table.getRowCount());
    }

    @Test
    void aSearchThatDoesNotParseMarksTheFieldAndFiltersNothing() {
        checked("vpn.example.com", "high");
        checked("mail.example.com", null);
        tab().flush();
        java.awt.Color normal = tab().searchField.getForeground();
        String tip = tab().searchField.getToolTipText();
        tab().searchField.setText("vpn nonsense:1");
        assertEquals(2, tab().table.getRowCount());
        assertEquals("Unknown search term \"nonsense:1\". " + tip, tab().searchField.getToolTipText());
        assertTrue(!normal.equals(tab().searchField.getForeground()));
        assertEquals("error", tab().searchField.getClientProperty("JComponent.outline"));
        tab().searchField.setText("vpn");
        assertEquals(1, tab().table.getRowCount());
        assertEquals(normal, tab().searchField.getForeground());
        assertEquals(tip, tab().searchField.getToolTipText());
        assertEquals(null, tab().searchField.getClientProperty("JComponent.outline"));
    }

    @Test
    void theSearchAppliesTogetherWithTheFilterAndShowAllClearsBoth() {
        checked("vpn.example.com", "high");
        checked("vpn-old.example.com", null);
        checked("mail.example.com", "high");
        tab().flush();
        tab().filterBox.setSelectedItem(ResultsFilter.WITH_LEAKS);
        tab().searchField.setText("vpn");
        assertEquals(List.of("vpn.example.com"), shownHosts());
        tab().searchField.setText("mail vpn");
        assertEquals(0, tab().table.getRowCount());
        assertEquals("No hosts match \"With leaks\" and the search. 3 hosts in total.", tab().emptyLabel.getText());
        tab().showAllButton.doClick(0);
        assertEquals("", tab().searchField.getText());
        assertEquals(ResultsFilter.ALL, tab().filterBox.getSelectedItem());
        assertEquals(3, tab().table.getRowCount());
    }

    @Test
    void emptyTextNamesTheSearch() {
        assertEquals("No hosts match the search. 9 hosts in total.",
                RadarTab.emptyText("example.com", ResultsFilter.ALL, 0, 9, true, true, "vpn"));
        assertEquals("No hosts match \"Check failed\" and the search. 1 host in total.",
                RadarTab.emptyText("example.com", ResultsFilter.FAILED, 0, 1, true, true, "vpn"));
        assertEquals("No hosts match \"Check failed\". 9 hosts in total.",
                RadarTab.emptyText("example.com", ResultsFilter.FAILED, 0, 9, true, true, ""));
    }

    @Test
    void controlFJumpsToTheSearchFieldOnTheRadarTabOnly() {
        javax.swing.KeyStroke key = javax.swing.KeyStroke.getKeyStroke(KeyEvent.VK_F, RadarTab.shortcutMask());
        Object name = tab().getInputMap(javax.swing.JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).get(key);
        assertTrue(name != null, "no Ctrl+F binding on the tab");
        // The table, the domain field and the Burp window are not touched.
        assertEquals(null, tab().table.getInputMap(javax.swing.JComponent.WHEN_FOCUSED).get(key));
        assertEquals(null, tab().getInputMap(javax.swing.JComponent.WHEN_IN_FOCUSED_WINDOW).get(key));
        assertEquals(null, tab().getInputMap(javax.swing.JComponent.WHEN_FOCUSED).get(key));
        tab().searchField.setText("vpn");
        tab().searchField.select(0, 0);
        tab().getActionMap().get(name).actionPerformed(new java.awt.event.ActionEvent(tab(), 0, ""));
        assertEquals("vpn", tab().searchField.getSelectedText());
    }

    @Test
    void theSearchFieldHasALabelAndAGrammarTip() {
        assertSame(tab().searchField, tab().searchLabel.getLabelFor());
        String tip = tab().searchField.getToolTipText();
        for (String part : new String[] {"host:", "stealer>0", "work>=10", "scope:in", "scope:out", "login:any", "status:failed",
                "type:remote", "breach>=2025"}) {
            assertTrue(tip.contains(part), part);
        }
    }
}
