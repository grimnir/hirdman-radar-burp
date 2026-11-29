package pro.hirdman.radar.ui;

import static pro.hirdman.radar.ui.PlainText.label;
import static pro.hirdman.radar.ui.PlainText.plain;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.HeadlessException;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.function.ToIntFunction;
import java.util.stream.Collectors;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.DefaultComboBoxModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.event.PopupMenuEvent;
import javax.swing.event.PopupMenuListener;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.Version;
import pro.hirdman.radar.api.Meta;
import pro.hirdman.radar.api.Radar;
import pro.hirdman.radar.burp.BurpReport;
import pro.hirdman.radar.config.Options;
import pro.hirdman.radar.config.ProjectSwitch;
import pro.hirdman.radar.export.ReportBlock;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.jobs.Job;
import pro.hirdman.radar.jobs.JobKind;
import pro.hirdman.radar.jobs.JobQueue;
import pro.hirdman.radar.jobs.MetaGate;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.menu.ParentDomains;
import pro.hirdman.radar.model.HostNames;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;

/** The Hirdman Radar suite tab: domain field, Jobs strip, results table, server line and footer, in Burp's own theme. */
public final class RadarTab extends JPanel {

    static final String EMPTY = "No results yet. Enter a domain above, or right-click a host in Target, Proxy, Repeater or "
            + "Logger and choose Extensions > Hirdman Radar.";
    static final String COPY_DIAGNOSTICS = "Copy diagnostics";
    static final String SITE = "https://hirdman.pro";
    /** The footer link: the site with source tags, so visits from Burp can be told apart. */
    static final String SITE_LINK = Link.tagged(SITE);
    static final String WORKING = "Results appear here as hosts are checked.";
    static final String AUTO_WAIT = "Automatic checks wait while Burp's tasks are paused";
    static final String NOT_SAVED = "Results are not being saved to the project";
    static final String LOADING = "Loading saved results...";
    static final String NOT_LOADED = "Saved results could not be loaded. Details are in the extension's Errors tab.";
    static final String FIND_TIP = "List the subdomains of the domain without checking them. "
            + "Sends only the domain name to the radar server.";
    static final String CHECK_TIP = "Find the subdomains of the domain and check them for leaks. Sends the domain name to the "
            + "radar server; a repeat check also sends the subdomains that are new or not checked in the last 24 h.";
    static final String SAVED_TIP = "Show the server's last saved scan of the domain, up to 7 days old, without checking anything"
            + " now. Free: it takes no hosts from your hourly limit. Sends only the domain name to the radar server.";
    static final String RESCAN_TIP = "Scan the domain again instead of sending only its new subdomains and failed checks. "
            + "A domain is rescanned at most once an hour; until then the saved scan is shown. Hosts checked in the last 24 h "
            + "are not checked again. Unticks itself once the job is queued.";
    static final String STALE_TIP = "Check the hosts listed again: their last check is more than 7 days old. Sends their names to the "
            + "radar server and uses hosts of your hourly limit.";
    static final String NOT_A_DOMAIN = "Enter a domain name like example.com. IP addresses cannot be checked.";
    static final String PRIVATE_HINT = "This project is private: nothing is sent to the radar server. Untick \"Private project\" "
            + "at the bottom of this tab to check a domain.";
    private static final String[] REMOVE_BUTTONS = {"Remove", "Cancel"};
    private static final Duration PERIOD = Duration.ofMillis(250);
    private static final String TABLE_CARD = "table";
    private static final String EMPTY_CARD = "empty";
    private static final String OVERVIEW_CARD = "overview";
    static final String NOTICE_SEEN = "noticeSeen";
    private static final List<String> NOTICE = List.of(
            "Hirdman Radar sends the domains and host names you pick to the radar server and gets back counts only. "
                    + "Requests, responses, cookies and paths from your project stay in Burp.",
            "New in-scope hosts from traffic are sent only if you turn that on in " + StatusText.SETTINGS_PATH + ".",
            "For a project whose host names must not leave Burp, tick \"Private project\" at the bottom of this tab.");

    private final MontoyaApi api;
    private final ResultStore store;
    private final JobQueue queue;
    private final Supplier<Options> options;
    private final MetaGate gate;
    private final ProjectSwitch projectSwitch;
    private final @Nullable ToIntFunction<List<HostResult>> report;
    private final Function<List<String>, String> addToSiteMap;
    private final Function<List<HostResult>, String> toOrganizer;
    private final Function<List<HostResult>, String> toRepeater;
    /** Every background task of the tab; unload stops them. */
    private final TabTasks background;
    private final TabLog log;
    /** Rows and jobs change apart: a job's progress alone does not refresh the table. */
    private final UpdateCoalescer rowUpdates = new UpdateCoalescer(PERIOD, this::flushRows);
    private final UpdateCoalescer jobUpdates = new UpdateCoalescer(PERIOD, this::flushJobs);
    private final Registration scopeWatch;
    final Timer timer;

    /** Another copy of the plugin is loaded in this project; set once, at load. */
    final WrapText otherCopy = new WrapText("");
    final JPanel noticePanel = new JPanel(new BorderLayout(12, 0));
    final List<WrapText> noticeLines = NOTICE.stream().map(WrapText::new).toList();
    final JButton gotItButton = new JButton("Got it");
    /** "Open settings" beside the notice's line about traffic checks, beside the out-of-scope hint, and by the version. */
    final Link noticeSettings;
    final Link scopeSettings;
    final Link footerSettings;
    final JMenuItem diagnosticsItem = new JMenuItem(COPY_DIAGNOSTICS);
    final JPopupMenu versionMenu = new JPopupMenu();
    final JTextField domainField = new JTextField(24);
    final JButton findButton = new JButton("Find subdomains");
    final JButton checkButton = new JButton("Find and check");
    final JButton savedButton = new JButton("Show saved scan (free)");
    final JCheckBox rescanBox = new JCheckBox("Rescan");
    final JLabel domainLabel = new JLabel("Domain");
    final WrapText domainHint = new WrapText("");
    /** Offers the registrable domain when a host was typed. */
    final JButton hintButton = new Link("");
    final ScopeCheckButton scopeCheck;
    final JobsPanel jobsPanel;
    final DoneLine doneLine = new DoneLine();
    final JScrollPane jobsScroll;
    final JComboBox<String> domainBox = new JComboBox<>();
    final JLabel summaryLabel = plain(new JLabel());
    final WrapText cardLabel = new WrapText("");
    final WrapText scopeHint = new WrapText("");
    final JPanel restPanel = new JPanel(new BorderLayout(6, 0));
    final WrapText restLabel = new WrapText("");
    final JButton restButton = new JButton("Check them");
    final JButton importantButton = new JButton(RestCheck.importantText(0));
    final JComboBox<ResultsFilter> filterBox = new JComboBox<>(ResultsFilter.values());
    final JLabel showLabel = new JLabel("Show");
    final JLabel searchLabel = new JLabel("Search");
    final JTextField searchField = new JTextField(14);
    /** Checks again the hosts the "Checked more than 7 days ago" filter shows; visible only then. */
    final JButton staleButton = new JButton("Check again");
    final ResultsTableModel model;
    final ResultsTable table;
    /** The table of all domains, shown while "All domains" is chosen. */
    final OverviewPane overview;
    final JPanel emptyCard = new JPanel(new BorderLayout(0, 8));
    final WrapText emptyLabel = new WrapText(EMPTY);
    final JButton showAllButton = new JButton("Show all");
    final ServerStatus server;
    /** Shown while Burp refuses to save the results: they are lost when Burp closes. */
    final JLabel savingWarning = label(NOT_SAVED);
    /** While Burp's tasks are paused and automatic checks of hosts seen in traffic wait. */
    final JLabel autoWait = label(AUTO_WAIT);
    /** While the saved results load, or when they could not be. */
    final JLabel loadNote = label(LOADING);
    final JCheckBox projectBox = new JCheckBox("Private project: send nothing to the radar server");
    final JLabel projectHelp = label("(?)");
    final JButton link = new Link("hirdman.pro");
    final JLabel versionLabel = new Note("Hirdman Radar " + Version.current());
    final JPopupMenu rowMenu = new JPopupMenu();
    final ExportActions export;
    /** Puts text on the system clipboard; tests replace it. */
    Consumer<String> clipboard = this::copy;
    /** The window dialogs open over: Burp's main window, not this tab (BApp Store rule). */
    final Supplier<Component> dialogParent;
    /** Tells the user something that needs no answer; tests replace it. */
    Consumer<String> message;
    /** Asks before a big host check; tests replace it. */
    SendConfirm confirm;
    /** Remove / Cancel with Cancel as the default: a removed check costs a server check to get back. */
    Predicate<String> confirmRemove;
    /** Whether the tab is on screen; tests replace it. */
    BooleanSupplier shown = this::isShowing;
    private final AtomicBoolean scopeChanged = new AtomicBoolean();
    /** The domains the list showed at the last flush. */
    private volatile Set<String> listed = Set.of();

    private final CardLayout cardLayout = new CardLayout();
    private final JPanel cards = new JPanel(cardLayout);
    private final JMenuItem checkSelectedItem = new JMenuItem("Check selected hosts");
    private final JMenuItem importantItem = new JMenuItem(RestCheck.importantText(0));
    private final JMenuItem checkAgainItem = new JMenuItem("Check again");
    private final JMenuItem recheckItem = new JMenuItem("Re-check failed");
    private final JMenuItem scopeItem = new JMenuItem("Add selected to scope");
    private final JMenuItem siteMapItem = new JMenuItem("Add selected to site map");
    private final JMenuItem organizerItem = new JMenuItem("Send login page to Organizer");
    private final JMenuItem repeaterItem = new JMenuItem("Send login page to Repeater");
    private final JMenuItem issuesItem = new JMenuItem("Create issues for selected hosts");
    private final JMenuItem copyHostsItem = new JMenuItem("Copy hosts");
    private final JMenuItem copyCsvItem = new JMenuItem("Copy as CSV");
    private final JMenuItem copyReportItem = new JMenuItem("Copy for report");
    private final JMenuItem copyUrlsItem = new JMenuItem("Copy as URLs");
    private final JMenuItem removeItem = new JMenuItem("Remove from results");
    private final TriageActions triage;
    private final LoginView loginView;
    /** The host table over the details panel. */
    final DetailsSplit split;
    final DetailsPane details;
    /** How often the estimate was computed; tests read it. */
    int estimates;
    /** The domain the estimate is for, and whether stored rows of it changed since; the store calls from any thread. */
    private volatile @Nullable String estimateDomain;
    private final AtomicBoolean estimateStale = new AtomicBoolean();
    private boolean updatingDomains;
    /** "All domains" is chosen: the overview shows, the host table has no domain. Read on any thread. */
    private volatile boolean allDomains;
    private boolean loading;
    private boolean anyStored;
    private @Nullable String tipHost = "";
    /** The job a "Scan example.com instead" link replaces, and its kind. */
    private @Nullable Job hintJob;
    private @Nullable JobKind hintKind;

    /**
     * {@code report} turns the selected rows into Burp issues and returns how many it created, null where Burp has no
     * issues (Community Edition); {@code toOrganizer} copies the login pages of the rows from Burp's stores to Organizer and
     * returns the event log line, and {@code toRepeater} opens them in Repeater tabs; {@code scopeHosts} lists the hosts of the
     * site map that the given scope test passes. All
     * run in the background.
     */
    public RadarTab(MontoyaApi api, ResultStore store, JobQueue queue, MetaGate gate, Supplier<Options> options,
            ProjectSwitch projectSwitch, Supplier<Radar> radar, @Nullable ToIntFunction<List<HostResult>> report,
            Function<List<String>, String> addToSiteMap, Function<List<HostResult>, String> toOrganizer,
            Function<List<HostResult>, String> toRepeater,
            Function<Predicate<String>, List<String>> scopeHosts, BooleanSupplier verifyTls, Supplier<Component> dialogParent,
            Shortcuts shortcuts) {
        this(api, store, queue, gate, options, projectSwitch, radar, report, addToSiteMap, toOrganizer, toRepeater, scopeHosts, verifyTls,
                dialogParent, shortcuts, TabTasks.threads(), LoginView.none());
    }

    /** As above, with the viewer of the login page Burp holds for the selected host; unload closes it. */
    public RadarTab(MontoyaApi api, ResultStore store, JobQueue queue, MetaGate gate, Supplier<Options> options,
            ProjectSwitch projectSwitch, Supplier<Radar> radar, @Nullable ToIntFunction<List<HostResult>> report,
            Function<List<String>, String> addToSiteMap, Function<List<HostResult>, String> toOrganizer,
            Function<List<HostResult>, String> toRepeater,
            Function<Predicate<String>, List<String>> scopeHosts, BooleanSupplier verifyTls, Supplier<Component> dialogParent,
            Shortcuts shortcuts, LoginView loginView) {
        this(api, store, queue, gate, options, projectSwitch, radar, report, addToSiteMap, toOrganizer, toRepeater, scopeHosts, verifyTls,
                dialogParent, shortcuts, TabTasks.threads(), loginView);
    }

    RadarTab(MontoyaApi api, ResultStore store, JobQueue queue, MetaGate gate, Supplier<Options> options,
            ProjectSwitch projectSwitch, Supplier<Radar> radar, @Nullable ToIntFunction<List<HostResult>> report,
            Function<List<String>, String> addToSiteMap, Function<List<HostResult>, String> toOrganizer,
            Function<List<HostResult>, String> toRepeater,
            Function<Predicate<String>, List<String>> scopeHosts, BooleanSupplier verifyTls, Supplier<Component> dialogParent,
            Executor background) {
        this(api, store, queue, gate, options, projectSwitch, radar, report, addToSiteMap, toOrganizer, toRepeater, scopeHosts, verifyTls,
                dialogParent, Shortcuts.NONE, TabTasks.on(background), LoginView.none());
    }

    RadarTab(MontoyaApi api, ResultStore store, JobQueue queue, MetaGate gate, Supplier<Options> options,
            ProjectSwitch projectSwitch, Supplier<Radar> radar, @Nullable ToIntFunction<List<HostResult>> report,
            Function<List<String>, String> addToSiteMap, Function<List<HostResult>, String> toOrganizer,
            Function<List<HostResult>, String> toRepeater,
            Function<Predicate<String>, List<String>> scopeHosts, BooleanSupplier verifyTls, Supplier<Component> dialogParent,
            Shortcuts shortcuts, Executor background) {
        this(api, store, queue, gate, options, projectSwitch, radar, report, addToSiteMap, toOrganizer, toRepeater, scopeHosts, verifyTls,
                dialogParent, shortcuts, TabTasks.on(background), LoginView.none());
    }

    /** For tests: the viewer is given. */
    RadarTab(MontoyaApi api, ResultStore store, JobQueue queue, MetaGate gate, Supplier<Options> options,
            ProjectSwitch projectSwitch, Supplier<Radar> radar, @Nullable ToIntFunction<List<HostResult>> report,
            Function<List<String>, String> addToSiteMap, Function<List<HostResult>, String> toOrganizer,
            Function<List<HostResult>, String> toRepeater,
            Function<Predicate<String>, List<String>> scopeHosts, BooleanSupplier verifyTls, Supplier<Component> dialogParent,
            Shortcuts shortcuts, Executor background, LoginView loginView) {
        this(api, store, queue, gate, options, projectSwitch, radar, report, addToSiteMap, toOrganizer, toRepeater, scopeHosts, verifyTls,
                dialogParent, shortcuts, TabTasks.on(background), loginView);
    }

    private RadarTab(MontoyaApi api, ResultStore store, JobQueue queue, MetaGate gate, Supplier<Options> options,
            ProjectSwitch projectSwitch, Supplier<Radar> radar, @Nullable ToIntFunction<List<HostResult>> report,
            Function<List<String>, String> addToSiteMap, Function<List<HostResult>, String> toOrganizer,
            Function<List<HostResult>, String> toRepeater,
            Function<Predicate<String>, List<String>> scopeHosts, BooleanSupplier verifyTls, Supplier<Component> dialogParent,
            Shortcuts shortcuts, TabTasks background, LoginView loginView) {
        super(new BorderLayout(0, 6));
        this.loginView = loginView;
        this.api = api;
        this.dialogParent = dialogParent;
        this.message = m -> JOptionPane.showMessageDialog(dialogParent.get(), m, "Hirdman Radar", JOptionPane.INFORMATION_MESSAGE);
        this.confirm = SendConfirm.dialog(dialogParent);
        this.confirmRemove = q -> JOptionPane.showOptionDialog(dialogParent.get(), q, "Hirdman Radar", JOptionPane.DEFAULT_OPTION,
                JOptionPane.QUESTION_MESSAGE, null, REMOVE_BUTTONS, REMOVE_BUTTONS[1]) == 0;
        this.store = store;
        this.queue = queue;
        this.options = options;
        this.gate = gate;
        this.projectSwitch = projectSwitch;
        this.background = background;
        // After unload a task still running reaches neither Burp nor the server.
        ToIntFunction<List<HostResult>> issues = report;
        this.report = issues == null ? null : rows -> background.closed() ? 0 : issues.applyAsInt(rows);
        this.addToSiteMap = background.guard(addToSiteMap, "");
        this.toOrganizer = background.guard(toOrganizer, "");
        this.toRepeater = background.guard(toRepeater, "");
        // The walk asks Burp's scope about each origin once it is done; after unload it asks no more.
        Predicate<String> askScope = url -> !background.closed() && api.scope().isInScope(url);
        Supplier<List<String>> walk = background.guard(() -> scopeHosts.apply(askScope), List.of());
        Supplier<Radar> client = radar;
        radar = () -> {
            if (background.closed()) {
                throw new IllegalStateException("Hirdman Radar is unloaded");
            }
            return client.get();
        };
        this.log = TabLog.of(m -> background.ifOpen(() -> api.logging().raiseInfoEvent(m)),
                m -> background.ifOpen(() -> api.logging().logToError(m)),
                (m, e) -> background.ifOpen(() -> api.logging().logToError(m, e)));
        Predicate<String> inScope = h -> api.scope().isInScope(IssuePlanner.baseUrl(h));
        // The table asks it on the background tasks only, and after unload no more.
        this.model = new ResultsTableModel(store, h -> !background.closed() && inScope.test(h));
        this.table = new ResultsTable(model);
        this.overview = new OverviewPane(store, this::showDomain);
        this.triage = new TriageActions(table, store, dialogParent, api.userInterface()::applyThemeToComponent);
        model.scopeInBackground(background, SwingUtilities::invokeLater, table::refreshKeepingSelection);
        this.jobsPanel = new JobsPanel(queue, shortcuts.openSettings());
        this.jobsScroll = new JobsScroll(jobsPanel);
        // The parts call the tab's dialogs and clipboard through these lambdas, so tests can replace them later.
        Consumer<String> tell = m -> message.accept(m);
        SendConfirm ask = q -> confirm.ask(q);
        this.noticeSettings = Link.settings(shortcuts.openSettings());
        this.scopeSettings = Link.settings(shortcuts.openSettings());
        this.footerSettings = Link.settings(shortcuts.openSettings());
        this.server = new ServerStatus(options, verifyTls, gate, radar, background, log, url -> Link.browse(url, log),
                System::nanoTime, shortcuts.bapp(), shortcuts.openSettings());
        this.export = new ExportActions(model, store, options, inScope, background, log, tell, t -> clipboard.accept(t),
                dialogParent, api.userInterface()::applyThemeToComponent);
        export.overview = () -> allDomains ? overview.model : null;
        if (this.report != null) {
            export.offerBurpReport(new BurpReport(api)::write);
        }
        this.scopeCheck = new ScopeCheckButton(options, store, queue, walk, server::limitsNow, background, background::closed,
                log, tell, ask);

        this.details = new DetailsPane(loginView, table::requestFocusInWindow);
        this.split = new DetailsSplit(cards, details.tabs, () -> api.persistence().preferences().getInteger(DetailsSplit.KEY),
                v -> api.persistence().preferences().setInteger(DetailsSplit.KEY, v));
        watchSelection();
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        add(north(), BorderLayout.NORTH);
        add(results(), BorderLayout.CENTER);
        add(south(), BorderLayout.SOUTH);
        buildRowMenu();
        buildDiagnostics(shortcuts.diagnose(), verifyTls);

        doneLine.onFresh = this::freshCheck;
        doneLine.onRetry = d -> {
            showDomain(d);
            if (!rescanBox.isSelected()) {
                rescanBox.doClick(0);
            }
        };
        doneLine.allowed = this::importantCount;
        doneLine.onShowLogins = this::showLoginsWithLeaks;
        doneLine.onCheckImportant = (d, n) -> {
            List<String> ordered = RestCheck.ordered(store.domain(d), model::inScope);
            checkMostImportant(ordered.subList(0, Math.min(n, ordered.size())), doneLine.actions, doneLine::importantQueued);
        };
        // Only a change to the shown domain, a new or gone domain, or one the list lacks redraws the table.
        store.addDomainListener(domains -> {
            if (touchesShownRows(domains)) {
                rowUpdates.mark();
            }
            String typed = estimateDomain;
            if (typed != null && domains.contains(typed)) {
                estimateStale.set(true);
            }
        });
        // The limits of a new /meta answer decide how many hosts "Check the most important" names.
        gate.addListener(m -> SwingUtilities.invokeLater(() -> {
            showRest();
            showEstimate();
        }));
        domainField.getDocument().addDocumentListener(new SimpleDocumentListener(this::showEstimate));
        rescanBox.addActionListener(e -> showEstimate());
        scopeWatch = api.scope().registerScopeChangeHandler(e -> {
            scopeChanged.set(true);
            rowUpdates.mark();
        });
        timer = new Timer(rowUpdates.periodMillis(), e -> tick());
        flush();
        api.userInterface().applyThemeToComponent(this);
        api.userInterface().applyThemeToComponent(rowMenu);
        api.userInterface().applyThemeToComponent(triage.statusMenu.getPopupMenu());
        api.userInterface().applyThemeToComponent(export.menu);
    }

    private JPanel north() {
        domainLabel.setLabelFor(domainField);
        domainLabel.setDisplayedMnemonic(KeyEvent.VK_D);
        rescanBox.setToolTipText(RESCAN_TIP);
        rescanBox.setMnemonic(KeyEvent.VK_R);
        findButton.setMnemonic(KeyEvent.VK_F);
        findButton.setToolTipText(FIND_TIP);
        checkButton.setMnemonic(KeyEvent.VK_C);
        checkButton.setToolTipText(CHECK_TIP);
        domainField.addActionListener(e -> submit(JobKind.FIND_AND_CHECK));
        checkButton.addActionListener(e -> submit(JobKind.FIND_AND_CHECK));
        savedButton.setToolTipText(SAVED_TIP);
        savedButton.addActionListener(e -> submit(JobKind.SAVED_SCAN));
        findButton.addActionListener(e -> submit(JobKind.FIND_SUBDOMAINS));
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        row.add(domainLabel);
        row.add(domainField);
        row.add(findButton);
        row.add(checkButton);
        row.add(savedButton);
        row.add(rescanBox);
        row.add(Box.createHorizontalStrut(12));
        row.add(scopeCheck.button);
        domainHint.setVisible(false);
        hintButton.setVisible(false);
        hintButton.addActionListener(e -> scanHintDomain());
        JPanel hint = new JPanel(new BorderLayout(6, 0));
        hint.setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 0));
        hint.add(domainHint, BorderLayout.CENTER);
        hint.add(hintButton, BorderLayout.EAST);
        JPanel form = new JPanel(new BorderLayout(0, 4));
        form.add(row, BorderLayout.CENTER);
        form.add(hint, BorderLayout.SOUTH);
        jobsScroll.setBorder(BorderFactory.createTitledBorder("Jobs"));
        otherCopy.setVisible(false);
        JPanel notes = new JPanel(new BorderLayout(0, 6));
        notes.add(otherCopy, BorderLayout.NORTH);
        notes.add(notice(), BorderLayout.SOUTH);
        JPanel top = new JPanel(new BorderLayout(0, 6));
        top.add(notes, BorderLayout.NORTH);
        top.add(form, BorderLayout.SOUTH);
        JPanel north = new JPanel(new BorderLayout(0, 6));
        north.add(top, BorderLayout.NORTH);
        JPanel jobs = new JPanel(new BorderLayout(0, 4));
        jobs.add(doneLine.panel, BorderLayout.NORTH);
        jobs.add(jobsScroll, BorderLayout.CENTER);
        north.add(jobs, BorderLayout.CENTER);
        return north;
    }

    /** What leaves Burp, shown once per user until Got it. */
    private JPanel notice() {
        JPanel lines = new JPanel();
        lines.setLayout(new BoxLayout(lines, BoxLayout.Y_AXIS));
        noticeLines.forEach(lines::add);
        JPanel button = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
        button.add(noticeSettings);
        button.add(gotItButton);
        noticePanel.add(lines, BorderLayout.CENTER);
        noticePanel.add(button, BorderLayout.EAST);
        noticePanel.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createEtchedBorder(),
                BorderFactory.createEmptyBorder(6, 8, 6, 8)));
        noticePanel.setVisible(!Boolean.TRUE.equals(api.persistence().preferences().getBoolean(NOTICE_SEEN)));
        gotItButton.addActionListener(e -> {
            api.persistence().preferences().setBoolean(NOTICE_SEEN, true);
            noticePanel.setVisible(false);
        });
        return noticePanel;
    }

    private JPanel results() {
        domainBox.addActionListener(e -> {
            String d = (String) domainBox.getSelectedItem();
            if (updatingDomains || d == null) {
                return;
            }
            if (d.equals(DomainsOverviewModel.ALL)) {
                showAllDomains();
            } else if (allDomains || !d.equals(model.domain())) {
                showDomain(d);
            }
        });
        filterBox.addActionListener(e -> {
            model.setFilter((ResultsFilter) filterBox.getSelectedItem());
            showStale();
        });
        staleButton.setToolTipText(STALE_TIP);
        staleButton.setVisible(false);
        staleButton.addActionListener(e -> checkStale());
        model.addTableModelListener(e -> {
            summaryLabel.setText(model.summary());
            showStale();
            showCard();
            showScopeHint();
            showRest();
            showEmptyState();
        });
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        header.add(new JLabel("Results"));
        header.add(domainBox);
        header.add(summaryLabel);
        showLabel.setLabelFor(filterBox);
        showLabel.setDisplayedMnemonic(KeyEvent.VK_S);
        header.add(showLabel);
        header.add(filterBox);
        buildSearch();
        header.add(searchLabel);
        header.add(searchField);
        header.add(staleButton);
        header.add(export.button);
        cards.add(new JScrollPane(table), TABLE_CARD);
        cards.add(overview.component(), OVERVIEW_CARD);
        showAllButton.addActionListener(e -> {
            searchField.setText("");
            filterBox.setSelectedItem(ResultsFilter.ALL);
        });
        JPanel showAll = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        showAll.add(showAllButton);
        emptyCard.add(emptyLabel, BorderLayout.NORTH);
        emptyCard.add(showAll, BorderLayout.CENTER);
        emptyCard.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));
        cards.add(emptyCard, EMPTY_CARD);
        JPanel p = new JPanel(new BorderLayout(0, 4));
        cardLabel.setVisible(false);
        JPanel top = new JPanel(new BorderLayout(0, 4));
        top.add(header, BorderLayout.NORTH);
        top.add(cardLabel, BorderLayout.SOUTH);
        p.add(top, BorderLayout.NORTH);
        p.add(split, BorderLayout.CENTER);
        scopeHint.setVisible(false);
        restButton.addActionListener(e -> checkRest());
        importantButton.addActionListener(e -> model.rest().ifPresent(r -> checkMostImportant(r.hosts(), importantButton)));
        importantButton.setVisible(false);
        JPanel restButtons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        restButtons.add(importantButton);
        restButtons.add(restButton);
        restPanel.add(restLabel, BorderLayout.CENTER);
        restPanel.add(restButtons, BorderLayout.EAST);
        restPanel.setVisible(false);
        JPanel hints = new JPanel(new BorderLayout());
        hints.add(restPanel, BorderLayout.NORTH);
        scopeSettings.setVisible(false);
        JPanel scopeRow = new JPanel(new BorderLayout(6, 0));
        scopeRow.add(scopeHint, BorderLayout.CENTER);
        scopeRow.add(scopeSettings, BorderLayout.EAST);
        hints.add(scopeRow, BorderLayout.SOUTH);
        p.add(hints, BorderLayout.SOUTH);
        return p;
    }

    /** The Find and check tip adds what the typed domain may cost this hour, when its subdomains are already known. */
    private void showEstimate() {
        estimates++;
        Optional<String> domain = HostNames.domainInput(domainField.getText());
        estimateDomain = domain.orElse(null);
        estimateStale.set(false);
        Instant now = Instant.now();
        long hosts = domain.map(d -> store.domain(d).stream().filter(r -> rescanBox.isSelected() || !r.freshAt(now)).count())
                .orElse(0L);
        String estimate = LimitsText.estimate((int) Math.min(hosts, Integer.MAX_VALUE), gate.last().map(Meta::limits).orElse(null))
                .map(e -> " " + e).orElse("");
        checkButton.setToolTipText(CHECK_TIP + estimate);
    }

    /** The domain's card from its last scan, above the table; hidden while the server sent none. */
    private void showCard() {
        String line = model.cardLine();
        cardLabel.setText(line);
        cardLabel.setVisible(!line.isEmpty());
    }

    /** Shown while the domain on screen was scanned and some of its subdomains are still only found. */
    private void showRest() {
        Optional<RestCheck> rest = model.rest();
        restLabel.setText(rest.map(RestCheck::line).orElse(""));
        restPanel.setVisible(rest.isPresent());
        int n = rest.map(r -> importantCount(r.hosts().size())).orElse(0);
        boolean offer = rest.isPresent() && n > 0 && n < rest.get().hosts().size();
        importantButton.setVisible(offer);
        if (offer) {
            importantButton.setText(RestCheck.importantText(n));
        }
    }

    /** How many hosts the last /meta answer lets "Check the most important" send, 0 while the limits are not known. */
    private int importantCount(int available) {
        Meta.Limits limits = gate.last().map(Meta::limits).orElse(null);
        return limits == null ? 0 : RestCheck.important(limits, available);
    }

    /**
     * The most important of {@code ordered} (most important first), as many as this hour allows, asked afresh in the
     * background; {@code busy} is off while it asks.
     */
    private void checkMostImportant(List<String> ordered, JComponent busy) {
        checkMostImportant(ordered, busy, () -> { });
    }

    /** As above; {@code queued} runs when a job was queued, not when the send was refused. */
    private void checkMostImportant(List<String> ordered, JComponent busy, Runnable queued) {
        if (ordered.isEmpty() || sayIfPrivate()) {
            return;
        }
        Options o = options.get();
        busy.setEnabled(false);
        background.execute(() -> {
            Meta.Limits limits = server.limitsNow(o);
            SwingUtilities.invokeLater(() -> {
                busy.setEnabled(true);
                int n = RestCheck.important(limits, ordered.size());
                if (n <= 0) {
                    message.accept(RestCheck.NONE_LEFT);
                } else if (confirm.allows(n)) {
                    queue.submit(JobKind.CHECK_HOSTS, null, ordered.subList(0, n), false);
                    queued.run();
                }
            });
        });
    }

    /** A few hosts go at once; more wait for a question with this hour's allowance, asked afresh in the background. */
    private void checkRest() {
        Optional<RestCheck> rest = model.rest();
        if (rest.isEmpty() || sayIfPrivate()) {
            return;
        }
        Options o = options.get();
        RestCheck r = rest.get();
        if (r.hosts().size() <= SendConfirm.QUIET_HOSTS) {
            queue.submit(JobKind.CHECK_HOSTS, null, r.hosts(), false);
            return;
        }
        restButton.setEnabled(false);
        background.execute(() -> {
            Meta.Limits limits = server.limitsNow(o);
            SwingUtilities.invokeLater(() -> {
                restButton.setEnabled(true);
                if (confirm.ask(r.question(limits))) {
                    queue.submit(JobKind.CHECK_HOSTS, null, r.hosts(), false);
                }
            });
        });
    }

    /** The search words and the key that jumps to the field, on this tab only: no Burp hotkey. */
    private void buildSearch() {
        searchLabel.setLabelFor(searchField);
        searchField.setToolTipText(searchTip());
        searchField.putClientProperty("JTextField.placeholderText", "host or host:vpn stealer>0");
        searchField.getDocument().addDocumentListener(new SimpleDocumentListener(this::search));
        KeyStroke key = KeyStroke.getKeyStroke(KeyEvent.VK_F, shortcutMask());
        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(key, "radar.search");
        getActionMap().put("radar.search", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                searchField.requestFocusInWindow();
                searchField.selectAll();
            }
        });
    }

    static String searchTip() {
        return "Part of a host name, or words that must all match: host:vpn stealer>0 work>=10 scope:in scope:out login:any "
                + "status:failed type:remote breach>=2025. Compare with > >= < <= =. Stealer and work need a checked host; "
                + "breach is the year of the latest breach. Case does not matter. Works together with Show. "
                + KeyEvent.getModifiersExText(shortcutMask()) + "+F jumps here.";
    }

    /** Applies the text to the rows; a text that does not parse marks the field and narrows nothing. */
    private void search() {
        RowQuery q = RowQuery.parse(searchField.getText());
        String error = q.error();
        searchField.setToolTipText(error == null ? searchTip() : error + " " + searchTip());
        searchField.putClientProperty("JComponent.outline", error == null ? null : "error");
        searchField.setForeground(error == null ? null
                : RiskColors.text(Risk.HIGH, RiskColors.dark(searchField.getBackground())));
        model.setQuery(q);
    }

    private void showStale() {
        int n = model.getRowCount();
        staleButton.setVisible(model.filter() == ResultsFilter.STALE && n > 0);
        staleButton.setText(n > 0 ? "Check again (" + n + ")" : "Check again");
    }

    /** The hosts the stale filter shows go at once when there are a few; more wait for a question with this hour's allowance. */
    private void checkStale() {
        List<String> hosts = model.hosts();
        if (hosts.isEmpty() || sayIfPrivate()) {
            return;
        }
        if (hosts.size() <= SendConfirm.QUIET_HOSTS) {
            queue.checkAgain(hosts);
            return;
        }
        Options o = options.get();
        staleButton.setEnabled(false);
        background.execute(() -> {
            Meta.Limits limits = server.limitsNow(o);
            SwingUtilities.invokeLater(() -> {
                staleButton.setEnabled(true);
                if (confirm.ask(LimitsText.again(hosts.size(), limits))) {
                    queue.checkAgain(hosts);
                }
            });
        });
    }

    /** Shown while automatic issues skip out-of-scope hosts and some of them have leaks. */
    private void showScopeHint() {
        Options o = options.get();
        long out = o.autoIssues() && !o.includeOutOfScope() ? model.leaksOutOfScope() : 0;
        scopeHint.setText(out == 0 ? "" : outOfScope(out));
        scopeHint.setVisible(out > 0);
        scopeSettings.setVisible(out > 0);
    }

    static String outOfScope(long n) {
        String head = n == 1
                ? "1 host with leaks is out of Burp's scope, so it gets no issues. Add it"
                : StatusText.count(n, "host") + " with leaks are out of Burp's scope, so they get no issues. Add them";
        return head + " to scope, or tick \"Include out-of-scope hosts\" in " + StatusText.SETTINGS_PATH + ".";
    }

    private JPanel south() {
        link.setToolTipText(SITE);
        link.addActionListener(e -> background.execute(() -> Link.browse(SITE_LINK, log)));
        // Burp takes one settings panel per extension, so this per-project switch sits here, kept in the project file.
        projectBox.setSelected(projectSwitch.off());
        showPrivateTip();
        projectBox.addActionListener(e -> projectSwitch.set(projectBox.isSelected()));
        // The menu bar's item sets it too.
        projectSwitch.addListener(off -> {
            projectBox.setSelected(off);
            if (off) {
                // A job waiting out a limit stops now, not when its wait ends.
                queue.jobs().forEach(queue::retryNow);
            }
            server.check();
        });
        JPanel south = new JPanel(new BorderLayout(0, 4));
        south.add(serverRow(), BorderLayout.NORTH);
        south.add(footer(), BorderLayout.SOUTH);
        return south;
    }

    /** The server line on the left, the project switch on the right. */
    private JPanel serverRow() {
        // Try again first: a long reason is cut at the right edge, never the button; the tip has it whole.
        JPanel line = new JPanel(new BorderLayout(6, 0));
        line.add(server.tryAgainButton, BorderLayout.WEST);
        line.add(server.label, BorderLayout.CENTER);
        JPanel notes = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        notes.add(server.releaseLink);
        notes.add(server.settingsLink);
        notes.add(server.tlsWarning);
        savingWarning.setFont(savingWarning.getFont().deriveFont(Font.BOLD));
        savingWarning.setToolTipText("Burp did not take the last save of the results: the project file may be read-only or the "
                + "disk full. Results checked since then are lost when Burp closes. Details are in the extension's Errors tab.");
        savingWarning.setVisible(false);
        notes.add(savingWarning);
        autoWait.setVisible(false);
        notes.add(autoWait);
        loadNote.setVisible(false);
        notes.add(loadNote);
        line.add(notes, BorderLayout.EAST);
        JPanel row = new JPanel(new BorderLayout(12, 0));
        row.add(line, BorderLayout.CENTER);
        JPanel project = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        project.add(projectBox);
        project.add(projectHelp);
        row.add(project, BorderLayout.EAST);
        return row;
    }

    /** The footer note on the left, the version and the site link on the right. */
    private JPanel footer() {
        JPanel footer = new JPanel(new BorderLayout(12, 0));
        footer.add(server.footerLabel, BorderLayout.CENTER);
        JPanel corner = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        corner.add(footerSettings);
        corner.add(versionLabel);
        corner.add(link);
        footer.add(corner, BorderLayout.EAST);
        return footer;
    }

    /** The block for a problem report: in the Export menu and on a right click on the version. */
    private void buildDiagnostics(Shortcuts.Diagnose diagnose, BooleanSupplier verifyTls) {
        JMenuItem exportItem = new JMenuItem(COPY_DIAGNOSTICS);
        Runnable copyIt = () -> clipboard.accept(diagnose.text(options.get(), verifyTls.getAsBoolean(), store.all().size(),
                queue.jobs().size()));
        exportItem.addActionListener(e -> copyIt.run());
        diagnosticsItem.addActionListener(e -> copyIt.run());
        export.menu.addSeparator();
        export.menu.add(exportItem);
        versionMenu.add(diagnosticsItem);
        versionLabel.setComponentPopupMenu(versionMenu);
        api.userInterface().applyThemeToComponent(versionMenu);
    }

    private void buildRowMenu() {
        checkSelectedItem.addActionListener(e -> checkHosts(table.selectedHosts()));
        importantItem.addActionListener(e -> checkMostImportant(RestCheck.ordered(table.selected(), model::inScope), importantItem));
        checkAgainItem.addActionListener(e -> checkAgain(table.selectedHosts()));
        recheckItem.addActionListener(e -> checkHosts(model.failed()));
        scopeItem.addActionListener(e -> addToScope());
        siteMapItem.addActionListener(e -> addSelectedToSiteMap(table.selectedHosts()));
        organizerItem.addActionListener(e -> sendToOrganizer(table.selected()));
        repeaterItem.addActionListener(e -> sendToRepeater(table.selected()));
        repeaterItem.setToolTipText("Nothing is sent until you click Send in Repeater");
        issuesItem.addActionListener(e -> createIssues(table.selected()));
        KeyStroke copyKey = KeyStroke.getKeyStroke(KeyEvent.VK_C, shortcutMask());
        KeyStroke deleteKey = KeyStroke.getKeyStroke(KeyEvent.VK_DELETE, 0);
        copyHostsItem.addActionListener(e -> copyHosts());
        copyHostsItem.setAccelerator(copyKey);
        copyCsvItem.addActionListener(e -> clipboard.accept(model.csv(table.selectedModelRows())));
        copyReportItem.addActionListener(e -> copyForReport());
        copyReportItem.setToolTipText("One Markdown block per selected host for a report: counts, sources, login page and check date."
                + " The triage note is not included.");
        copyUrlsItem.addActionListener(e -> copyUrls());
        removeItem.addActionListener(e -> removeSelected());
        removeItem.setAccelerator(deleteKey);
        // The table's own Ctrl+C would copy every cell; this one copies host names like the menu.
        bind("radar.copyHosts", this::copyHosts, copyKey);
        bind("radar.remove", this::removeSelected, deleteKey, KeyStroke.getKeyStroke(KeyEvent.VK_BACK_SPACE, 0));
        rowMenu.add(checkSelectedItem);
        rowMenu.add(importantItem);
        rowMenu.add(checkAgainItem);
        rowMenu.add(recheckItem);
        rowMenu.addSeparator();
        rowMenu.add(scopeItem);
        rowMenu.add(siteMapItem);
        rowMenu.add(organizerItem);
        rowMenu.add(repeaterItem);
        if (report != null) {
            rowMenu.add(issuesItem);
        }
        rowMenu.addSeparator();
        rowMenu.add(copyHostsItem);
        rowMenu.add(copyCsvItem);
        rowMenu.add(copyReportItem);
        rowMenu.add(copyUrlsItem);
        rowMenu.addSeparator();
        rowMenu.add(triage.editItem);
        rowMenu.add(triage.statusMenu);
        rowMenu.addSeparator();
        rowMenu.add(removeItem);
        rowMenu.addPopupMenuListener(new PopupMenuListener() {
            @Override
            public void popupMenuWillBecomeVisible(PopupMenuEvent e) {
                prepareRowMenu();
            }

            @Override
            public void popupMenuWillBecomeInvisible(PopupMenuEvent e) {
            }

            @Override
            public void popupMenuCanceled(PopupMenuEvent e) {
            }
        });
        table.setComponentPopupMenu(rowMenu);
        // A right-click on an unselected row acts on that row, as elsewhere in Burp.
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                int row = table.rowAtPoint(e.getPoint());
                if (SwingUtilities.isRightMouseButton(e) && row >= 0 && !table.isRowSelected(row)) {
                    table.setRowSelectionInterval(row, row);
                    prepareRowMenu();
                }
            }
        });
    }

    void prepareRowMenu() {
        boolean any = table.getSelectedRowCount() > 0;
        for (JMenuItem i : List.of(checkSelectedItem, checkAgainItem, scopeItem, siteMapItem, issuesItem, copyHostsItem, copyCsvItem, copyReportItem, copyUrlsItem,
                removeItem)) {
            i.setEnabled(any);
        }
        recheckItem.setEnabled(!model.failed().isEmpty());
        triage.prepare();
        prepareImportantItem();
        boolean anyLogin = table.selected().stream().anyMatch(r -> r.login() != null);
        organizerItem.setEnabled(anyLogin);
        repeaterItem.setEnabled(anyLogin);
    }

    /** The item names how many of the selected hosts not checked yet it sends; off when all of them would go anyway. */
    private void prepareImportantItem() {
        int found = RestCheck.ordered(table.selected(), model::inScope).size();
        int n = importantCount(found);
        boolean offer = n > 0 && n < found;
        importantItem.setText(RestCheck.importantText(offer ? n : 0));
        importantItem.setEnabled(offer);
    }

    /**
     * Shows the domain of the first host with a row and selects its hosts. A search that hides one is cleared, then
     * the filter.
     */
    public void reveal(List<String> hosts) {
        List<HostResult> rows = hosts.stream().map(store::host).flatMap(Optional::stream).toList();
        if (rows.isEmpty()) {
            return;
        }
        String domain = rows.get(0).domain();
        Set<String> wanted = rows.stream().filter(r -> r.domain().equals(domain)).map(HostResult::host)
                .collect(Collectors.toSet());
        showDomain(domain);
        if (!table.hosts().containsAll(wanted)) {
            searchField.setText("");
        }
        if (!table.hosts().containsAll(wanted)) {
            filterBox.setSelectedItem(ResultsFilter.ALL);
        }
        table.selectHosts(wanted);
    }

    private void submit(JobKind kind) {
        String raw = domainField.getText().trim();
        Optional<String> d = HostNames.domainInput(raw);
        // A line under the field, not a dialog: a typo is not worth a window.
        String problem = inputProblem(raw, d);
        if (d.isEmpty() || !problem.isEmpty()) {
            showHint(problem, null);
            domainField.requestFocusInWindow();
            return;
        }
        String domain = d.get();
        // A host is checked as typed; the line offers its domain instead.
        String base = ParentDomains.base(domain);
        boolean host = !base.equals(domain);
        if (host) {
            showHint(isHost(domain, base), base);
        } else {
            showHint("", null);
        }
        domainField.setText(domain);
        // A saved scan is never rescanned: it sends no check.
        Job job = queue.submit(kind, domain, List.of(), kind != JobKind.SAVED_SCAN && rescanBox.isSelected());
        hintJob = host ? job : null;
        hintKind = kind;
        // A click that joins an active job without a rescan leaves the box ticked: nothing was rescanned.
        if (job.rescan()) {
            rescanBox.setSelected(false);
        }
        showDomain(domain);
        jobUpdates.mark();
    }

    /** The domain's hosts with leaks and a login page seen, from the done line. */
    private void showLoginsWithLeaks(String domain) {
        showDomain(domain);
        // A search left from before would hide the rows the link counted.
        searchField.setText("");
        filterBox.setSelectedItem(ResultsFilter.LOGIN_WITH_LEAKS);
    }

    /** The "Fresh check" after a saved scan: the normal check of the domain, which the user asks for. */
    private void freshCheck(String domain) {
        if (sayIfPrivate()) {
            return;
        }
        queue.submit(JobKind.FIND_AND_CHECK, domain, List.of(), false);
        showDomain(domain);
        jobUpdates.mark();
    }

    /** Why the typed text cannot be checked, or "" when it can (or nothing was typed). */
    private String inputProblem(String raw, Optional<String> d) {
        if (d.isEmpty()) {
            return raw.isEmpty() ? "" : NOT_A_DOMAIN;
        }
        if (!HostNames.isPublic(d.get())) {
            return internal(d.get());
        }
        if (options.get().offForProject()) {
            return PRIVATE_HINT;
        }
        return "";
    }

    static String internal(String name) {
        return name + " is an internal name; the server cannot check it.";
    }

    static String isHost(String host, String base) {
        return host + " is a host. Scan " + base + " instead?";
    }

    /** The line under the field, with a link to the registrable domain when {@code base} is set. */
    private void showHint(String text, @Nullable String base) {
        domainHint.setText(text);
        domainHint.setVisible(!text.isEmpty());
        hintButton.setText(base == null ? "" : "Scan " + base);
        hintButton.setVisible(base != null);
    }

    /** Replaces the job of the host typed with one for its domain. */
    private void scanHintDomain() {
        JobKind kind = hintKind;
        if (kind == null) {
            return;
        }
        String base = ParentDomains.base(domainField.getText().trim());
        if (hintJob != null) {
            queue.cancel(hintJob);
            hintJob = null;
        }
        domainField.setText(base);
        submit(kind);
    }

    /** Cmd on macOS, Ctrl elsewhere; Ctrl without a screen. */
    static int shortcutMask() {
        try {
            return Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx();
        } catch (HeadlessException e) {
            return InputEvent.CTRL_DOWN_MASK;
        }
    }

    private void bind(String name, Runnable action, KeyStroke... keys) {
        for (KeyStroke k : keys) {
            table.getInputMap(JComponent.WHEN_FOCUSED).put(k, name);
        }
        table.getActionMap().put(name, new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                action.run();
            }
        });
    }

    private void copyHosts() {
        List<String> hosts = table.selectedHosts();
        if (!hosts.isEmpty()) {
            clipboard.accept(String.join("\n", hosts));
        }
    }

    /** The selected hosts as report blocks, in table order; the triage note is not part of them. */
    private void copyForReport() {
        List<HostResult> rows = table.selected();
        if (!rows.isEmpty()) {
            clipboard.accept(ReportBlock.of(rows, options.get().issueOptions().site()));
        }
    }

    private void copyUrls() {
        List<String> hosts = table.selectedHosts();
        if (!hosts.isEmpty()) {
            clipboard.accept(hosts.stream().map(IssuePlanner::baseUrl).collect(Collectors.joining("\n")));
        }
    }

    private void removeSelected() {
        List<String> hosts = table.selectedHosts();
        if (hosts.size() > 1 && !confirmRemove.test("Remove " + StatusText.count(hosts.size(), "host") + " from the results?")) {
            return;
        }
        store.remove(hosts);
    }

    private void checkHosts(List<String> hosts) {
        if (!sayIfPrivate() && confirm.allows(queue.toSend(hosts).size())) {
            queue.submit(JobKind.CHECK_HOSTS, null, hosts, false);
        }
    }

    private void checkAgain(List<String> hosts) {
        if (!sayIfPrivate() && confirm.allows(hosts.size())) {
            queue.checkAgain(hosts);
        }
    }

    /** A job in a private project would fail at once, so the user is told instead. */
    private boolean sayIfPrivate() {
        if (!options.get().offForProject()) {
            return false;
        }
        message.accept(ServerLine.OFF_FOR_PROJECT.text());
        return true;
    }

    /** One Burp call per host, so off the EDT; the scope column follows on the next tick. */
    private void addToScope() {
        List<String> hosts = table.selectedHosts();
        background.execute(() -> {
            hosts.forEach(h -> background.ifOpen(() -> api.scope().includeInScope(IssuePlanner.baseUrl(h))));
            scopeChanged.set(true);
            rowUpdates.mark();
        });
    }

    private void addSelectedToSiteMap(List<String> hosts) {
        background.execute(() -> log.info(addToSiteMap.apply(hosts)));
    }

    /** Copies the login pages of the rows to Organizer in the background; local to Burp, so it works in a private project too. */
    public void sendToOrganizer(List<HostResult> rows) {
        List<HostResult> logins = rows.stream().filter(r -> r.login() != null).toList();
        background.execute(() -> log.info(toOrganizer.apply(logins)));
    }

    /** Opens the login pages of the rows in Repeater tabs in the background; nothing is sent, so it works in a private project too. */
    public void sendToRepeater(List<HostResult> rows) {
        List<HostResult> logins = rows.stream().filter(r -> r.login() != null).toList();
        background.execute(() -> log.info(toRepeater.apply(logins)));
    }

    private void createIssues(List<HostResult> rows) {
        // The menu item is there only where Burp has issues.
        ToIntFunction<List<HostResult>> report = this.report;
        if (report == null) {
            return;
        }
        long out = options.get().includeOutOfScope() ? 0
                : rows.stream().filter(r -> r.hasLeaks() && !model.inScope(r.host())).count();
        background.execute(() -> {
            int created = report.applyAsInt(rows);
            log.info("Hirdman Radar: created " + StatusText.count(created, "issue") + " for "
                    + StatusText.count(rows.size(), "host") + (out == 0 ? "" : ". " + outOfScope(out)));
        });
    }

    private void copy(String text) {
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
        } catch (HeadlessException | IllegalStateException e) {
            log.error("Hirdman Radar: the clipboard is not available: " + e);
        }
    }

    /** Whether the saved results are still loading, or could not be loaded; on the EDT. */
    public void showLoad(boolean loading, boolean failed) {
        this.loading = loading;
        loadNote.setText(loading ? LOADING : NOT_LOADED);
        loadNote.setVisible(loading || failed);
        // The loaded rows may not have reached the table yet.
        flush();
    }

    /** "Check in-scope hosts" of the menu bar: the tab's button, from any tool; on the EDT. */
    public void checkInScopeHosts() {
        scopeCheck.check();
    }

    /** "Import JSON..." of the menu bar; on the EDT. */
    public void importJson() {
        export.importJson();
    }

    /** Names the other copy of the plugin loaded in this project; on the EDT. */
    public void showOtherCopy(String text) {
        otherCopy.setText(text);
        otherCopy.setVisible(true);
    }

    /** Whether saving results to the project fails; on the EDT. */
    public void showSaving(boolean fails) {
        savingWarning.setVisible(fails);
    }

    /** Whether automatic checks of hosts seen in traffic wait because Burp's tasks are paused; on the EDT. */
    public void showAutoWait(boolean waiting) {
        autoWait.setVisible(waiting);
    }

    /** Called by the job queue from any thread. */
    public void jobsChanged() {
        jobUpdates.mark();
    }

    /** Called by the job queue from any thread when a job has finished: the line's hosts left are asked again. */
    public void jobFinished() {
        server.jobFinished();
    }

    /** Extension unload, see {@link #close(Duration)}; tests wait up to a second. */
    public void close() {
        close(Duration.ofSeconds(1));
    }

    /**
     * Extension unload: stops the timer and the scope watch, drops the background tasks still queued and interrupts the
     * running ones; true when they ended within {@code wait}. Those that go on call neither Burp nor the server.
     */
    public boolean close(Duration wait) {
        timer.stop();
        scopeWatch.deregister();
        loginView.close();
        return background.close(wait);
    }

    @Override
    public void addNotify() {
        super.addNotify();
        timer.start();
    }

    @Override
    public void removeNotify() {
        timer.stop();
        super.removeNotify();
    }

    /** A hidden tab does no work: changes wait for the first tick after it is shown again. */
    void tick() {
        if (shown.getAsBoolean()) {
            rowUpdates.tick();
            jobUpdates.tick();
            server.watch();
            showPrivateTip();
        }
    }

    /**
     * What Burp knows about the hosts, set once after the tab is built, on the EDT. Without Burp issues (Community Edition)
     * their column and filter are hidden.
     */
    public void setHostMarks(HostMarks marks) {
        model.setMarks(marks);
        if (!marks.hasBurpIssues()) {
            table.hideBurpIssues();
            filterBox.removeItem(ResultsFilter.BURP_FINDINGS);
        }
    }

    /** A mark changed, on any thread: the table shows it on its next tick. */
    public void marksChanged() {
        rowUpdates.mark();
    }

    /** Whether a store change touches what the table and the domain list show; on any thread. */
    private boolean touchesShownRows(Set<String> domains) {
        if (allDomains) {
            return true;
        }
        String shownDomain = model.domain();
        Set<String> known = listed;
        for (String d : domains) {
            if (d.equals(shownDomain) || !known.contains(d) || !store.hasDomain(d)) {
                return true;
            }
        }
        return false;
    }

    /** Applies every change since the last flush; runs on the EDT. */
    void flush() {
        flushJobs();
        flushRows();
    }

    private void flushJobs() {
        List<Job> jobs = queue.jobs();
        jobsPanel.show(jobs);
        doneLine.show(jobs, store::domain);
        jobsScroll.setVisible(jobsPanel.hasJobs());
        showEmptyState();
    }

    /** The table's model change shows the empty state, if any. */
    private void flushRows() {
        if (scopeChanged.getAndSet(false)) {
            model.forgetScope();
        }
        List<String> stored = store.domains();
        listed = Set.copyOf(stored);
        anyStored = !stored.isEmpty();
        refreshDomains(stored);
        table.refreshKeepingSelection();
        showSelected();
        if (allDomains) {
            overview.refresh();
            summaryLabel.setText(overview.summary());
        }
        // A new scan can change the card without changing a row.
        showCard();
        // Only rows of the typed domain change the estimate.
        if (estimateStale.get()) {
            showEstimate();
        }
    }

    /** The table, or what its place says when it has no rows to show. */
    private void showEmptyState() {
        if (allDomains) {
            cardLayout.show(cards, OVERVIEW_CARD);
            return;
        }
        int total = model.getRowCount() > 0 || model.domain() == null ? 0 : store.domain(model.domain()).size();
        boolean working = queue.jobs().stream().anyMatch(j -> !j.state().finished());
        String text = loading && !anyStored && model.getRowCount() == 0 ? LOADING
                : emptyText(model.domain(), model.filter(), model.getRowCount(), total, anyStored, working,
                        model.query().isEmpty() ? "" : searchField.getText());
        if (text != null) {
            emptyLabel.setText(text);
            showAllButton.setVisible(total > 0);
        }
        cardLayout.show(cards, text == null ? TABLE_CARD : EMPTY_CARD);
    }

    /** Null while rows are shown; otherwise why there are none: the filter, a job on its way, or nothing done yet. */
    static @Nullable String emptyText(@Nullable String domain, ResultsFilter filter, int shown, int total, boolean anyStored,
            boolean working) {
        return emptyText(domain, filter, shown, total, anyStored, working, "");
    }

    /** As above; {@code search} is the text of the search field when it narrows the rows, else empty. */
    static @Nullable String emptyText(@Nullable String domain, ResultsFilter filter, int shown, int total, boolean anyStored,
            boolean working, String search) {
        if (shown > 0) {
            return null;
        }
        if (total > 0) {
            String what = search.isEmpty() ? "\"" + filter + "\""
                    : filter == ResultsFilter.ALL ? "the search" : "\"" + filter + "\" and the search";
            return "No hosts match " + what + ". " + StatusText.count(total, "host") + " in total.";
        }
        if (working) {
            return domain == null ? WORKING : "Results for " + domain + " appear here as hosts are checked.";
        }
        return anyStored && domain != null ? "No results for " + domain + "." : EMPTY;
    }

    static String privateTip(@Nullable String serverHost) {
        return "For engagements where host names must not leave Burp. While ticked, this project sends nothing to "
                + (serverHost == null ? "the radar server" : serverHost) + ": no checks, no subdomain search, no traffic checks. "
                + "Results already here stay. Other projects are not affected.";
    }

    /** The Private project tip names the server of the current Server URL. */
    private void showPrivateTip() {
        String host = options.get().serverHost();
        if (!Objects.equals(host, tipHost)) {
            tipHost = host;
            String tip = privateTip(host);
            projectBox.setToolTipText(tip);
            projectHelp.setToolTipText(tip);
        }
    }

    /** The details panel follows the selection; Enter in the table moves the keyboard to it. */
    private void watchSelection() {
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showSelected();
            }
        });
        details.tabs.addChangeListener(e -> showSelected());
        bind("radar.details", details::focus, KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0));
    }

    /** The details of the one selected host, read from the store so a check or a note that just landed shows. */
    private void showSelected() {
        List<HostResult> rows = table.selected().stream().map(r -> store.host(r.host()).orElse(r)).toList();
        details.show(rows);
        // The login page is looked up only while its tab is open, and for one host.
        loginView.show(details.loginTabShown() && rows.size() == 1 ? rows.get(0) : null, background);
    }

    /** Shows one domain's hosts, leaving the overview of all domains if it was open. */
    private void showDomain(String domain) {
        allDomains = false;
        model.setDomain(domain);
        refreshDomains(store.domains());
        showMode();
    }

    /** Shows the overview of all domains in place of the host table. */
    private void showAllDomains() {
        allDomains = true;
        model.setDomain(null);
        overview.refresh();
        showMode();
    }

    /** The host-only controls and the table card follow the mode; "All domains" has no hosts to filter, search or export. */
    private void showMode() {
        boolean hosts = !allDomains;
        for (JComponent c : List.of(filterBox, showLabel, searchField, searchLabel)) {
            c.setEnabled(hosts);
        }
        export.syncItems();
        if (allDomains) {
            summaryLabel.setText(overview.summary());
            staleButton.setVisible(false);
        }
        showEmptyState();
    }

    /** The chooser lists the stored domains, plus the one on screen while its first rows are on the way. */
    private void refreshDomains(List<String> stored) {
        List<String> domains = new ArrayList<>(stored);
        if (allDomains && domains.isEmpty()) {
            // The last domain was removed: nothing is left to overview.
            allDomains = false;
            showMode();
        }
        String current = allDomains ? DomainsOverviewModel.ALL : model.domain();
        if (!allDomains) {
            if (current == null && !domains.isEmpty()) {
                current = domains.get(0);
                model.setDomain(current);
            }
            if (current != null && !domains.contains(current)) {
                domains.add(current);
            }
        }
        // The synthetic first entry is not a domain of the store, so it is never saved or remembered.
        if (!domains.isEmpty()) {
            domains.add(0, DomainsOverviewModel.ALL);
        }
        List<String> shown = new ArrayList<>();
        for (int i = 0; i < domainBox.getItemCount(); i++) {
            shown.add(domainBox.getItemAt(i));
        }
        updatingDomains = true;
        try {
            if (!shown.equals(domains)) {
                domainBox.setModel(new DefaultComboBoxModel<>(domains.toArray(new String[0])));
            }
            domainBox.setSelectedItem(current);
        } finally {
            updatingDomains = false;
        }
    }

    /** The Jobs strip grows with its rows up to about four of them, then scrolls. */
    private static final class JobsScroll extends JScrollPane {

        JobsScroll(JobsPanel view) {
            super(view);
        }

        @Override
        public Dimension getPreferredSize() {
            Dimension d = super.getPreferredSize();
            return new Dimension(d.width, Math.min(d.height, getFontMetrics(getFont()).getHeight() * 9));
        }
    }

    /** The plugin version beside the site link, small and in the same colour. */
    private static final class Note extends JLabel {

        Note(String text) {
            super(text);
            putClientProperty("html.disable", Boolean.TRUE);
            setToolTipText("Plugin version. Right-click to copy diagnostics for a problem report.");
        }

        @Override
        public void updateUI() {
            super.updateUI();
            Link.secondary(this);
        }
    }
}
