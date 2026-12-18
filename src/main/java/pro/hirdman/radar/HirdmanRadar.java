package pro.hirdman.radar;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Registration;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import java.awt.Component;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.function.ToIntFunction;
import javax.swing.SwingUtilities;
import pro.hirdman.radar.api.ConnectionSettings;
import pro.hirdman.radar.api.Radar;
import pro.hirdman.radar.api.RadarClient;
import pro.hirdman.radar.burp.BurpFindings;
import pro.hirdman.radar.burp.BurpIssues;
import pro.hirdman.radar.burp.BurpMarks;
import pro.hirdman.radar.burp.BurpOrganizer;
import pro.hirdman.radar.burp.BurpRepeater;
import pro.hirdman.radar.burp.BurpSiteMap;
import pro.hirdman.radar.burp.BurpThread;
import pro.hirdman.radar.burp.BurpTransport;
import pro.hirdman.radar.burp.Diagnostics;
import pro.hirdman.radar.burp.HarvestScanCheck;
import pro.hirdman.radar.burp.HistoryMarks;
import pro.hirdman.radar.burp.HostHarvest;
import pro.hirdman.radar.burp.HostTraffic;
import pro.hirdman.radar.burp.LoginViewer;
import pro.hirdman.radar.burp.LoginWatch;
import pro.hirdman.radar.burp.OwnRequests;
import pro.hirdman.radar.burp.ProjectStore;
import pro.hirdman.radar.burp.ProxyHighlight;
import pro.hirdman.radar.burp.RadarEditor;
import pro.hirdman.radar.burp.RadarHotKeys;
import pro.hirdman.radar.burp.RadarMenu;
import pro.hirdman.radar.burp.RadarMenuBar;
import pro.hirdman.radar.burp.RadarPayloads;
import pro.hirdman.radar.burp.RadarScanCheck;
import pro.hirdman.radar.burp.RadarSettings;
import pro.hirdman.radar.burp.ResponseChecks;
import pro.hirdman.radar.burp.ScopeIssues;
import pro.hirdman.radar.burp.SharedTimer;
import pro.hirdman.radar.burp.SingleCopy;
import pro.hirdman.radar.burp.TaskPause;
import pro.hirdman.radar.burp.TrafficWatcher;
import pro.hirdman.radar.config.ProjectSwitch;
import pro.hirdman.radar.jobs.JobQueue;
import pro.hirdman.radar.jobs.JobRunner;
import pro.hirdman.radar.jobs.MetaGate;
import pro.hirdman.radar.jobs.Sleeper;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.traffic.NewHostBatcher;
import pro.hirdman.radar.ui.Browser;
import pro.hirdman.radar.ui.Edt;
import pro.hirdman.radar.ui.RadarTab;
import pro.hirdman.radar.ui.Shortcuts;

/** Burp entry point: builds the parts and hands them to Burp. Decisions live in the tested classes. */
public final class HirdmanRadar implements BurpExtension {

    /** The name in Burp's extension list and the BApp Store; the tab, menu and settings keep the short one. */
    static final String NAME = "Hirdman Radar: Subdomain Leak Check";
    /** Unload must not hold Burp up: the job queue takes up to 2 s of this, queued Burp calls the rest. */
    static final Duration UNLOAD_BUDGET = Duration.ofSeconds(4);
    static final Duration BURP_THREAD_WAIT = Duration.ofSeconds(2);
    /** A response being searched ends within milliseconds; the waiting ones are dropped. */
    static final Duration RESPONSE_WAIT = Duration.ofMillis(500);
    /** Unload during the load of saved results waits this long for it, then saves nothing. */
    static final Duration LOAD_WAIT = Duration.ofSeconds(2);
    /** The shared timer runs short tasks only, so its end is not waited for long. */
    static final Duration TIMER_WAIT = Duration.ofMillis(500);
    /** The tab's background tasks and the job threads, once interrupted, end at once unless a Burp call ignores it. */
    static final Duration TAB_WAIT = Duration.ofSeconds(1);
    static final Duration JOBS_WAIT = Duration.ofSeconds(1);

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);
        SingleCopy copy = SingleCopy.of(api);
        try {
            start(api, copy);
        } catch (RuntimeException | Error e) {
            // No unload handler runs after a failed load: a claim left here would make every later load back off.
            copy.release();
            throw e;
        }
    }

    private void start(MontoyaApi api, SingleCopy copy) {
        Logging log = api.logging();
        // Community Edition has no scanner and no issues: everything else works the same.
        boolean pro = hasScanner(api.burpSuite().version().edition());

        // The one timer thread of the plugin: saves, the traffic check, re-checks and batch gathering. Shut down last.
        SharedTimer timer = new SharedTimer(log::logToError);
        ProjectSwitch projectSwitch = new ProjectSwitch(api.persistence().extensionData());
        RadarSettings settings = new RadarSettings(api, projectSwitch::off, pro);
        ProjectStore project = new ProjectStore(api.persistence().extensionData(), log::logToError, log::logToError, timer);
        // Starts empty: the saved results load in the background once everything is built, see the end.
        ResultStore store = new ResultStore();

        OwnRequests ownRequests = new OwnRequests(settings::serverUrl);
        BurpTransport transport = new BurpTransport(api.http(), settings::verifyTls, projectSwitch::off, log::logToError,
                ownRequests);
        Supplier<Radar> radar = () -> RadarClient.of(settings.serverUrl(), transport);
        Consumer<String> events = e -> {
            if (JobRunner.isFailure(e)) {
                log.raiseErrorEvent(e);
            } else {
                log.raiseInfoEvent(e);
            }
        };
        MetaGate gate = new MetaGate();
        // A job's client is made for the server of the settings snapshot the job runs with.
        JobRunner runner = new JobRunner(server -> new RadarClient(new ConnectionSettings(server), transport), store, gate,
                Sleeper.real(), () -> JobRunner.RunOptions.of(settings.snapshot()), events, log::logToError);
        // Issues and site map calls go to their own thread: job polling must never wait on Burp.
        BurpThread burpThread = new BurpThread(log::logToError);
        // Set first at unload: walks of Burp's stores for login pages and issues end at the next item and add nothing.
        AtomicBoolean unloading = new AtomicBoolean();
        BurpSiteMap siteMap = new BurpSiteMap(api, store, burpThread, timer);
        // The queue starts working before the tab exists, so its changes reach the tab through this reference.
        AtomicReference<RadarTab> tabRef = new AtomicReference<>();
        JobQueue queue = new JobQueue(runner, job -> {
            RadarTab t = tabRef.get();
            if (t != null) {
                t.jobsChanged();
            }
            // Results cost the hourly limit: a finished job is saved at once, not on the next 30 s tick; the line's limits follow.
            if (job.state().finished()) {
                project.saveNow();
                // On a large site map found hosts gather for minutes: the job's end puts them in now.
                siteMap.flush();
                if (t != null) {
                    t.jobFinished();
                }
            }
        }, timer);
        // Jobs wait until the saved results are in: a job's rows saved before would lose the saved rows of their domain.
        queue.pause();
        project.throttleWhile(queue::busy);

        // Dialogs open over Burp's main window (BApp Store rule), wherever the user is.
        Supplier<Component> suiteFrame = () -> api.userInterface().swingUtils().suiteFrame();
        // A second copy in the project leaves traffic checks and automatic issues to the first: both would spend the limit.
        String otherCopy = copy.check(suiteFrame);
        if (otherCopy != null) {
            log.raiseErrorEvent(otherCopy);
        }

        // Community Edition has no issues, so the tab offers no issue action.
        BurpIssues issues = pro ? new BurpIssues(api, () -> settings.snapshot().issueOptions(), burpThread, timer,
                unloading::get) : null;
        ScopeIssues scopeIssues = issues == null || otherCopy != null ? null
                : autoIssues(api, settings, store, issues, burpThread, timer);
        ToIntFunction<List<HostResult>> createIssues = issues == null ? null : issues::reportAgain;
        store.addCheckListener(row -> {
            if (settings.snapshot().addToSiteMap()) {
                siteMap.addFound(List.of(row.host()));
            }
        });
        store.addFoundListener(hosts -> {
            if (settings.snapshot().addToSiteMap()) {
                siteMap.addFound(hosts);
            }
        });

        // What Burp knows about the hosts, for the Burp issues and Traffic columns; the tab hears each change.
        Runnable marksChanged = () -> {
            RadarTab t = tabRef.get();
            if (t != null) {
                t.marksChanged();
            }
        };
        BurpFindings findings = pro ? new BurpFindings(api, store, burpThread, timer, marksChanged, log::logToError) : null;
        // A copy that backs off watches no traffic, so it flags none.
        HostTraffic hostTraffic = otherCopy == null ? new HostTraffic(api, h -> store.peek(h).isPresent(), burpThread, timer,
                marksChanged, log::logToError, log::logToError) : null;
        Registration findingsHandler = findings == null ? null : api.scanner().registerAuditIssueHandler(findings::handle);
        if (hostTraffic != null) {
            // A host that leaks after its check gets its site map lookup too.
            store.addCheckListener(row -> {
                if (row.hasLeaks()) {
                    hostTraffic.lookUp(List.of(row.host()));
                }
            });
        }

        Diagnostics.Burp burpFacts = Diagnostics.burp(api);

        RadarTab tab = Edt.call(() -> {
            RadarTab t = new RadarTab(api, store, queue, gate, settings::snapshot, projectSwitch, radar, createIssues,
                    siteMap::addSelected, new BurpOrganizer(api, unloading::get)::send, new BurpRepeater(api, unloading::get)::send,
                    inScope -> BurpSiteMap.inScopeHosts(api.siteMap(), inScope), settings::verifyTls, suiteFrame,
                    new Shortcuts(api.extension().isBapp(), api.userInterface()::openSettingsWindow,
                            (o, tls, rows, jobs) -> Diagnostics.text(burpFacts, Version.current(), o, tls, rows, jobs)),
                    new LoginViewer(api, unloading::get));
            t.setHostMarks(new BurpMarks(findings, hostTraffic));
            t.showLoad(true, false);
            if (otherCopy != null) {
                t.showOtherCopy(otherCopy);
            }
            return t;
        });
        tabRef.set(tab);
        project.addStateListener(() -> SwingUtilities.invokeLater(() -> {
            tab.showLoad(project.loading(), project.loadFailed());
            tab.showSaving(project.savingFails());
        }));
        api.userInterface().registerSuiteTab("Hirdman Radar", tab);
        RadarMenu radarMenu = new RadarMenu(queue, tab, suiteFrame, projectSwitch::off, tab::reveal, store::host,
                tab::sendToOrganizer);
        api.userInterface().registerContextMenuItemsProvider(radarMenu);
        // The same actions on a hotkey or from Burp's command palette.
        List<Registration> hotKeys = RadarHotKeys.register(api.userInterface(), radarMenu, suiteFrame, log::logToOutput);
        // Both editions: the main actions and the Private project switch, from any tool.
        Registration menuBar = Edt.call(() -> RadarMenuBar.register(api.userInterface(), new RadarMenuBar.Actions(
                () -> RadarMenu.showTab(tab), tab::checkInScopeHosts, tab::importJson, api.userInterface()::openSettingsWindow),
                projectSwitch));
        api.userInterface().registerHttpRequestEditorProvider(context -> new RadarEditor(store,
                host -> queue.checkAgain(List.of(host)), host -> RadarMenu.show(tab, tab::reveal, List.of(host)), projectSwitch::off,
                url -> Browser.open(url, log::logToError), api.userInterface()::applyThemeToComponent));

        NewHostBatcher batcher = new NewHostBatcher(Duration.ofSeconds(60), Duration.ofHours(24),
                store::lastChecked, () -> settings.snapshot().serverHost());
        // Both only read responses Burp already has, never on Burp's proxy path: there a response is only queued for the
        // plugin's response thread. In Professional Burp's passive scanning hands the subdomain search its responses.
        LoginWatch loginWatch = new LoginWatch(store);
        HostHarvest harvest = new HostHarvest(store, settings::harvestResponses);
        ResponseChecks responseChecks = new ResponseChecks(pro ? List.of(loginWatch) : List.of(loginWatch, harvest),
                log::logToError, log::logToOutput);
        if (pro && otherCopy == null) {
            api.scanner().registerPassiveScanCheck(new HarvestScanCheck(harvest::read, log::logToError),
                    ScanCheckType.PER_REQUEST);
        }
        // A second copy watches nothing; it still drops its own radar calls that Burp gave credentials.
        BooleanSupplier watchTraffic = () -> otherCopy == null && settings.watchTraffic();
        TrafficWatcher traffic = new TrafficWatcher(batcher, watchTraffic, queue, log::logToError, log::logToError,
                r -> {
                    if (otherCopy == null) {
                        responseChecks.accept(r);
                    }
                }, timer, ownRequests, new TaskPause(() -> api.burpSuite().taskExecutionEngine())::paused,
                waiting -> SwingUtilities.invokeLater(() -> tab.showAutoWait(waiting)));
        if (hostTraffic != null) {
            traffic.onHost(hostTraffic::seen);
        }
        api.http().registerHttpHandler(traffic);
        api.proxy().registerResponseHandler(new ProxyHighlight(store, settings::highlightProxy, log::logToError));
        // Items logged before a host was checked get their mark in one history walk per 30 s; a backed-off copy leaves them.
        HistoryMarks historyMarks = new HistoryMarks(api, store, settings::highlightProxy, burpThread, timer, log::logToError);
        if (otherCopy == null) {
            store.addCheckListener(historyMarks::offer);
            historyMarks.start();
        }
        RadarPayloads.all(store::all, api.scope()::isInScope).forEach(api.intruder()::registerPayloadGeneratorProvider);
        project.start();
        // Until the saved results are in, nothing is saved and no job or traffic check runs; a check asked for waits.
        project.loadInBackground(store, () -> {
            queue.resume();
            if (otherCopy == null) {
                traffic.start();
            }
            // One site map lookup per host with leaks, one at a time on the Burp thread.
            if (hostTraffic != null) {
                hostTraffic.lookUpRows(store.all());
            }
            // On the Burp thread: one scope question per checked row, so a later scope pass knows what came in.
            if (scopeIssues != null) {
                scopeIssues.seed();
            }
        });

        api.extension().registerUnloadingHandler(() -> {
            long end = System.nanoTime() + UNLOAD_BUDGET.toNanos();
            unloading.set(true);
            // First: a load ending during unload must not start a job or the traffic check.
            runAll(log::logToError, project::unloading, menuBar::deregister, () -> hotKeys.forEach(Registration::deregister),
                    traffic::close, () -> responseChecks.close(left(end, RESPONSE_WAIT)), historyMarks::close, () -> {
                        if (findingsHandler != null) {
                            findingsHandler.deregister();
                        }
                    }, () -> {
                        if (findings != null) {
                            findings.close();
                        }
                    }, () -> {
                        if (hostTraffic != null) {
                            hostTraffic.close();
                        }
                    }, () -> tab.close(left(end, TAB_WAIT)), siteMap::close,
                    () -> {
                        if (issues != null) {
                            issues.close();
                        }
                    }, queue::shutdown,
                    () -> burpThread.close(left(end, BURP_THREAD_WAIT)), () -> queue.awaitStopped(left(end, JOBS_WAIT)),
                    () -> project.close(left(end, LOAD_WAIT)), copy::release, () -> stop(timer, left(end, TIMER_WAIT)));
        });
    }

    /** The scanner, and with it Burp's issues, are in Professional only; Burp DAST would need a mode without the tab. */
    static boolean hasScanner(BurpSuiteEdition edition) {
        return edition == BurpSuiteEdition.PROFESSIONAL;
    }

    /**
     * Professional: automatic issues on checks, login pages and scope changes, and the passive scan check; all of them
     * dedupe through {@code issues}. Checked rows and login notes go in batches; the settings are read once per batch.
     * Returns the scope pass, to seed once the saved results are in.
     */
    private static ScopeIssues autoIssues(MontoyaApi api, RadarSettings settings, ResultStore store, BurpIssues issues,
            BurpThread burpThread, ScheduledExecutorService timer) {
        Logging log = api.logging();
        store.addCheckListener(issues::offer);
        store.addLoginListener(issues::offerLogin);
        ScopeIssues scopeIssues = new ScopeIssues(store::all, () -> settings.snapshot().issueOptions(), api.scope()::isInScope,
                issues::reportAll, burpThread, log::logToError, (task, delay) -> SharedTimer.later(timer, task, delay));
        api.scope().registerScopeChangeHandler(scopeIssues);
        api.scanner().registerPassiveScanCheck(new RadarScanCheck(store::host, issues::forScan, log::logToError),
                ScanCheckType.PER_HOST);
        return scopeIssues;
    }

    /** The last unload step: the shared timer, once nothing else can queue on it, gets up to {@code wait} to end. */
    static void stop(ScheduledExecutorService timer, Duration wait) {
        timer.shutdownNow();
        try {
            timer.awaitTermination(wait.toNanos(), TimeUnit.NANOSECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** What is left of the unload budget ending at {@code end}, at most {@code max}. */
    static Duration left(long end, Duration max) {
        long left = Math.max(0, end - System.nanoTime());
        return left < max.toNanos() ? Duration.ofNanos(left) : max;
    }

    /** Unload: a failing step must not skip the final save. */
    static void runAll(BiConsumer<String, Throwable> error, Runnable... steps) {
        for (Runnable step : steps) {
            try {
                step.run();
            } catch (RuntimeException e) {
                error.accept("Hirdman Radar: unload step failed", e);
            }
        }
    }
}
