package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scope.Scope;
import burp.api.montoya.sitemap.SiteMap;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.issues.IssueOptions;
import pro.hirdman.radar.issues.IssueSpec;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.Risk;

class BurpIssuesTest {

    // Issue names come from the finding kind.
    static final String STEALER = "Host found in infostealer logs";
    static final String WORK = "Work email addresses found in breaches";
    static final String P = "Hirdman Radar: ";

    final List<String> calls = new CopyOnWriteArrayList<>();
    final List<String> added = new CopyOnWriteArrayList<>();
    final List<String> existing = new CopyOnWriteArrayList<>();
    final List<AuditIssue> others = new ArrayList<>();
    final List<String> errors = new CopyOnWriteArrayList<>();
    final List<Throwable> causes = new CopyOnWriteArrayList<>();
    String refused;
    boolean lookupFails;
    boolean inScope = true;
    IssueOptions options = new IssueOptions(true, false, Risk.LOW, null);

    BurpIssues issues() {
        Scope scope = fake(Scope.class, (m, a) -> {
            calls.add("scope " + a[0]);
            return inScope;
        });
        SiteMap siteMap = fake(SiteMap.class, (m, a) -> {
            if (m.equals("add")) {
                String name = ((AuditIssue) a[0]).name();
                if (name.equals(refused)) {
                    throw new IllegalStateException("Burp says no");
                }
                duringAdd.run();
                added.add(name);
                if (addsShowInBurp) {
                    existing.add(name);
                }
                return null;
            }
            return Fakes.DEFAULT;
        });
        Logging logging = fake(Logging.class, (m, a) -> {
            errors.add(m + " " + a[0]);
            if (a.length == 2) {
                causes.add((Throwable) a[1]);
            }
            return null;
        });
        MontoyaApi api = fake(MontoyaApi.class, Map.of("scope", scope, "siteMap", siteMap, "logging", logging));
        return new BurpIssues(api, () -> {
            optionReads.incrementAndGet();
            return options;
        }, roots -> {
            calls.add("existing " + String.join(" ", new java.util.TreeSet<>(roots)));
            if (lookupFails) {
                throw new IllegalStateException("lookup failed");
            }
            // What Burp has when the walk starts.
            List<AuditIssue> all = new ArrayList<>(others);
            existing.forEach(n -> all.add(issue(n, "https://vpn.example.com/")));
            duringWalk.run();
            return all;
        }, rows -> {
            evidenceAsked.add(rows.stream().map(HostResult::host).toList());
            evidenceHook.run();
            if (evidenceFails) {
                throw new IllegalStateException("walk failed");
            }
            Map<String, HttpRequestResponse> out = new java.util.HashMap<>();
            rows.stream().filter(r -> evidenceFor.contains(r.host())).forEach(r -> out.put(r.host(), page(r.host())));
            return out;
        }, (spec, evidence) -> {
            evidenceGiven.put(spec.name() + "|" + spec.baseUrl(), evidence);
            return issue(spec.name(), spec.baseUrl());
        }, (task, delay) -> {
            delays.add(delay);
            gathered.add(() -> burpThread.execute(task));
        }, () -> unloading);
    }

    /** The plugin's shared unload flag. */
    volatile boolean unloading;

    /** The login host lists the evidence lookup was asked for, and what each created issue was given. */
    final List<List<String>> evidenceAsked = new ArrayList<>();
    final Map<String, List<HttpRequestResponse>> evidenceGiven = new java.util.LinkedHashMap<>();
    final Set<String> evidenceFor = new java.util.HashSet<>();
    boolean evidenceFails;

    static HttpRequestResponse page(String host) {
        return fake(HttpRequestResponse.class, Map.of("request", fake(burp.api.montoya.http.message.requests.HttpRequest.class,
                Map.of("url", "https://" + host + "/login"))));
    }

    final java.util.concurrent.atomic.AtomicInteger optionReads = new java.util.concurrent.atomic.AtomicInteger();
    volatile Runnable duringWalk = () -> { };
    volatile Runnable duringAdd = () -> { };
    volatile Runnable evidenceHook = () -> { };
    /** An issue added through the site map is in Burp's list from then on. */
    boolean addsShowInBurp;

    /** Blocks until {@code release} opens, after opening {@code reached}. */
    static Runnable stopAt(java.util.concurrent.CountDownLatch reached, java.util.concurrent.CountDownLatch release) {
        return () -> {
            reached.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
    }

    @Test
    void creatingAgainWaitsForABatchThatIsAddingTheSameIssue() throws Exception {
        // The row menu runs on its own thread: clearing what this session knows while a batch adds an issue made it twice.
        addsShowInBurp = true;
        BurpIssues b = issues();
        java.util.concurrent.CountDownLatch adding = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        duringAdd = stopAt(adding, release);
        Thread batch = new Thread(() -> b.report(row(HostStatus.CHECKED, STEALER)));
        batch.start();
        assertTrue(adding.await(5, java.util.concurrent.TimeUnit.SECONDS));
        duringAdd = () -> { };
        Thread menu = new Thread(() -> b.reportAgain(List.of(row(HostStatus.CHECKED, STEALER))));
        menu.start();
        menu.join(300);
        release.countDown();
        batch.join();
        menu.join();
        assertEquals(List.of(P + STEALER), added);
    }

    @Test
    void creatingAgainIgnoresAWalkThatStartedBeforeIt() throws Exception {
        // A scan check's walk saw the issue before it was deleted in Burp; its late answer must not hide the issue asked for.
        existing.add(P + STEALER);
        BurpIssues b = issues();
        java.util.concurrent.CountDownLatch scanWalking = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch scanRelease = new java.util.concurrent.CountDownLatch(1);
        duringWalk = stopAt(scanWalking, scanRelease);
        Thread scan = new Thread(() -> b.forScan(row(HostStatus.CHECKED, STEALER)));
        scan.start();
        assertTrue(scanWalking.await(5, java.util.concurrent.TimeUnit.SECONDS));
        existing.clear();
        java.util.concurrent.CountDownLatch menuWalking = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch menuRelease = new java.util.concurrent.CountDownLatch(1);
        duringWalk = stopAt(menuWalking, menuRelease);
        java.util.concurrent.atomic.AtomicInteger made = new java.util.concurrent.atomic.AtomicInteger(-1);
        Thread menu = new Thread(() -> made.set(b.reportAgain(List.of(row(HostStatus.CHECKED, STEALER)))));
        menu.start();
        assertTrue(menuWalking.await(5, java.util.concurrent.TimeUnit.SECONDS));
        scanRelease.countDown();
        scan.join();
        menuRelease.countDown();
        menu.join();
        assertEquals(1, made.get());
        assertEquals(List.of(P + STEALER), added);
    }
    java.util.concurrent.Executor burpThread = Runnable::run;
    final List<java.time.Duration> delays = new ArrayList<>();
    final List<Runnable> gathered = new ArrayList<>();

    static final String LOGIN = "Login page on a host with leaked records";

    @Test
    void aBatchOfHostsIsOneWalkOfBurpsIssues() {
        // A replay of a scan with 400 hosts walked every issue of the project 400 times.
        BurpIssues b = issues();
        assertEquals(3, b.reportAll(List.of(row(HostStatus.CHECKED, STEALER), row("mail.example.com", HostStatus.CHECKED, STEALER),
                row("www.example.com", HostStatus.CLEAN), row("web.example.com", HostStatus.CHECKED, STEALER))));
        assertEquals(List.of("existing https://mail.example.com/ https://vpn.example.com/ https://web.example.com/"),
                calls.stream().filter(c -> c.startsWith("existing")).toList());
        assertEquals(1, optionReads.get(), "the settings are read once per batch");
    }

    @Test
    void burpsIssuesAreWalkedForTheirRootsOnly() {
        List<Boolean> matched = new ArrayList<>();
        SiteMap siteMap = fake(SiteMap.class, (m, a) -> {
            burp.api.montoya.sitemap.SiteMapFilter f = (burp.api.montoya.sitemap.SiteMapFilter) a[0];
            for (String url : new String[] {"https://VPN.example.com:443/login", "https://vpn.example.com", "http://vpn.example.com/",
                    "https://other.example.com/", "https://vpn.example.com:8443/", "not a url"}) {
                matched.add(f.matches(fake(burp.api.montoya.sitemap.SiteMapNode.class, Map.of("url", url))));
            }
            return List.of();
        });
        BurpIssues.existing(fake(MontoyaApi.class, Map.of("siteMap", siteMap)), Set.of("https://vpn.example.com/"), () -> false);
        assertEquals(List.of(true, true, false, false, false, false), matched);
    }

    @Test
    void theWalkDoesNotHoldUpTheScanner() throws Exception {
        // The passive scan check runs on Burp's scanner threads; it must not wait while another batch walks.
        BurpIssues b = issues();
        b.report(row(HostStatus.CHECKED, STEALER));
        java.util.concurrent.CountDownLatch walking = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        duringWalk = () -> {
            walking.countDown();
            try {
                release.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        Thread other = new Thread(() -> b.report(row("mail.example.com", HostStatus.CHECKED, STEALER)));
        other.start();
        try {
            assertTrue(walking.await(5, java.util.concurrent.TimeUnit.SECONDS));
            java.util.concurrent.CompletableFuture<List<AuditIssue>> scan = java.util.concurrent.CompletableFuture.supplyAsync(
                    () -> b.forScan(row(HostStatus.CHECKED, STEALER)));
            assertEquals(List.of(), scan.get(2, java.util.concurrent.TimeUnit.SECONDS));
        } finally {
            release.countDown();
            other.join();
        }
        assertEquals(List.of(P + STEALER, P + STEALER), added);
    }

    @Test
    void checkedRowsGatherIntoOneBatchOnTheBurpThread() {
        List<Runnable> queued = new ArrayList<>();
        burpThread = queued::add;
        BurpIssues b = issues();
        b.offer(row(HostStatus.CHECKED, STEALER));
        b.offer(row("mail.example.com", HostStatus.CHECKED, STEALER));
        b.offer(row(HostStatus.CHECKED, STEALER, WORK));
        assertEquals(List.of(BurpIssues.GATHER), delays);
        assertEquals(List.of(), calls, "the job thread never waits on Burp");
        gathered.remove(0).run();
        assertEquals(1, queued.size());
        queued.remove(0).run();
        assertEquals(List.of("existing https://mail.example.com/ https://vpn.example.com/"),
                calls.stream().filter(c -> c.startsWith("existing")).toList());
        assertEquals(List.of(P + STEALER, P + WORK, P + STEALER), added, "the newest row of a host counts");
        assertEquals(1, optionReads.get());
        b.offer(row("web.example.com", HostStatus.CHECKED, STEALER));
        assertEquals(2, delays.size());
    }

    @Test
    void gatheredRowsGetNoIssueWhenTheyAreNotAutomatic() {
        options = new IssueOptions(false, false, Risk.LOW, null);
        BurpIssues b = issues();
        b.offer(row(HostStatus.CHECKED, STEALER));
        b.offerLogin(row(HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        gathered.forEach(Runnable::run);
        assertEquals(List.of(), added);
        assertEquals(List.of(), calls);
    }

    static final pro.hirdman.radar.model.LoginPage LOGIN_PAGE = new pro.hirdman.radar.model.LoginPage(
            pro.hirdman.radar.model.LoginPage.Kind.PASSWORD_FORM, "Password form", "/login");

    @Test
    void aLoginNoteCreatesOnlyTheLoginIssue() {
        // The findings of the host were up at its check; an issue deleted in Burp as a false one stays deleted.
        BurpIssues b = issues();
        b.offerLogin(row(HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        gathered.remove(0).run();
        assertEquals(List.of(P + LOGIN), added);
        // A host that is also checked in the same batch gets everything.
        b.offerLogin(row("mail.example.com", HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        b.offer(row("mail.example.com", HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        gathered.remove(0).run();
        assertEquals(List.of(P + LOGIN, P + STEALER, P + LOGIN), added);
    }

    @Test
    void theLoginIssueCarriesThePageBurpStoredFoundInOnePassForTheBatch() {
        evidenceFor.addAll(List.of("vpn.example.com", "web.example.com"));
        BurpIssues b = issues();
        b.offerLogin(row("vpn.example.com", HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        b.offerLogin(row("mail.example.com", HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        b.offer(row("web.example.com", HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        b.offer(row("plain.example.com", HostStatus.CHECKED, STEALER));
        gathered.remove(0).run();
        assertEquals(List.of(List.of("vpn.example.com", "mail.example.com", "web.example.com")), evidenceAsked,
                "one lookup for every login host of the batch, none for a host without a login page");
        assertEquals(List.of(page("vpn.example.com").request().url()),
                evidenceGiven.get(P + LOGIN + "|https://vpn.example.com/").stream().map(i -> i.request().url()).toList());
        assertEquals(List.of(), evidenceGiven.get(P + LOGIN + "|https://mail.example.com/"), "nothing stored: as before");
        assertEquals(1, evidenceGiven.get(P + LOGIN + "|https://web.example.com/").size());
        assertEquals(List.of(), evidenceGiven.get(P + STEALER + "|https://web.example.com/"));
        assertEquals(List.of(), evidenceGiven.get(P + STEALER + "|https://plain.example.com/"));
        assertEquals(List.of(P + LOGIN, P + LOGIN, P + STEALER, P + LOGIN, P + STEALER), added.stream().toList().subList(0, 5));
    }

    @Test
    void noLookupWhenNoLoginIssueIsToBeCreated() {
        BurpIssues b = issues();
        b.reportAll(List.of(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of(), evidenceAsked);
        // Already known to this session or Burp: nothing to create, nothing to look up.
        b.offerLogin(row(HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        gathered.remove(0).run();
        assertEquals(1, evidenceAsked.size());
        b.offerLogin(row(HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        gathered.remove(0).run();
        assertEquals(1, evidenceAsked.size(), "the issue exists already");
    }

    @Test
    void aFailedLookupStillCreatesTheIssueAndLogsIt() {
        evidenceFails = true;
        BurpIssues b = issues();
        b.offerLogin(row(HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        gathered.remove(0).run();
        assertEquals(List.of(P + LOGIN), added);
        assertEquals(List.of(), evidenceGiven.get(P + LOGIN + "|https://vpn.example.com/"));
        assertEquals(1, errors.size(), errors.toString());
    }

    @Test
    void theScanCheckAndNonLoginIssuesGetNoLookup() {
        BurpIssues b = issues();
        b.forScan(row(HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        assertEquals(List.of(), evidenceAsked, "the passive scan check never walks Burp's stores");
    }

    @Test
    void afterUnloadGatheredRowsAreDropped() {
        BurpIssues b = issues();
        b.offer(row(HostStatus.CHECKED, STEALER));
        b.close();
        b.offer(row("mail.example.com", HostStatus.CHECKED, STEALER));
        gathered.forEach(Runnable::run);
        assertEquals(List.of(), added);
        assertEquals(1, delays.size());
    }

    @Test
    void unloadDuringTheWalkAddsNoIssue() {
        BurpIssues b = issues();
        duringWalk = () -> unloading = true;
        assertEquals(0, b.reportAll(List.of(row(HostStatus.CHECKED, STEALER), row("mail.example.com", HostStatus.CHECKED, STEALER))));
        assertEquals(List.of(), added);
    }

    @Test
    void closeDuringTheLoginLookupAddsNoIssue() {
        evidenceFor.add("vpn.example.com");
        java.util.concurrent.atomic.AtomicReference<BurpIssues> ref = new java.util.concurrent.atomic.AtomicReference<>();
        evidenceHook = () -> ref.get().close();
        ref.set(issues());
        ref.get().offerLogin(row(HostStatus.CHECKED, STEALER).withLogin(LOGIN_PAGE));
        gathered.remove(0).run();
        assertEquals(1, evidenceAsked.size());
        assertEquals(List.of(), added);
    }

    @Test
    void closeBetweenTwoAddsStopsTheRest() {
        java.util.concurrent.atomic.AtomicReference<BurpIssues> ref = new java.util.concurrent.atomic.AtomicReference<>();
        duringAdd = () -> ref.get().close();
        ref.set(issues());
        assertEquals(1, ref.get().report(row(HostStatus.CHECKED, STEALER, WORK)));
        assertEquals(List.of(P + STEALER), added);
    }

    @Test
    void theWalkOfBurpsIssuesStopsAtTheNextNodeOnceUnloading() {
        List<Boolean> matched = new ArrayList<>();
        java.util.concurrent.atomic.AtomicBoolean stop = new java.util.concurrent.atomic.AtomicBoolean();
        SiteMap siteMap = fake(SiteMap.class, (m, a) -> {
            burp.api.montoya.sitemap.SiteMapFilter f = (burp.api.montoya.sitemap.SiteMapFilter) a[0];
            for (String url : new String[] {"https://vpn.example.com/a", "https://vpn.example.com/b"}) {
                matched.add(f.matches(fake(burp.api.montoya.sitemap.SiteMapNode.class, Map.of("url", url))));
                stop.set(true);
            }
            return List.of();
        });
        BurpIssues.existing(fake(MontoyaApi.class, Map.of("siteMap", siteMap)), Set.of("https://vpn.example.com/"), stop::get);
        assertEquals(List.of(true, false), matched);
    }

    static AuditIssue issue(String name) {
        return fake(AuditIssue.class, Map.of("name", name));
    }

    static AuditIssue issue(String name, String baseUrl) {
        return fake(AuditIssue.class, Map.of("name", name, "baseUrl", baseUrl));
    }

    static HostResult row(HostStatus status, String... names) {
        return row("vpn.example.com", status, names);
    }

    static HostResult row(String host, HostStatus status, String... names) {
        List<Finding> findings = List.of(names).stream()
                .map(n -> new Finding(n.equals(WORK) ? "work_accounts" : "stealer_logs", "high", "tentative", n, "<p>d</p>", "<p>b</p>", "<p>r</p>")).toList();
        return new HostResult(host, "example.com", status, 3, 0, 0, 0, findings, Instant.EPOCH);
    }

    @Test
    void reportsEachFindingOncePerSession() {
        BurpIssues b = issues();
        assertEquals(2, b.report(row(HostStatus.CHECKED, STEALER, WORK)));
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER, WORK)));
        assertEquals(List.of(P + STEALER, P + WORK), added);
        assertEquals("scope https://vpn.example.com/", calls.get(0));
        assertEquals("existing https://vpn.example.com/", calls.get(1));
    }

    @Test
    void creatingAgainRecreatesAnIssueDeletedInBurp() {
        BurpIssues b = issues();
        assertEquals(1, b.report(row(HostStatus.CHECKED, STEALER)));
        // Deleted in Burp: its list stays empty, and this session still remembers the issue.
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER)));
        assertEquals(1, b.reportAgain(List.of(row(HostStatus.CHECKED, STEALER))));
        assertEquals(List.of(P + STEALER, P + STEALER), added);
    }

    @Test
    void creatingAgainAsksBurpEachTimeAndSkipsWhatItHas() {
        BurpIssues b = issues();
        b.report(row(HostStatus.CHECKED, STEALER));
        existing.add(P + STEALER);
        calls.clear();
        assertEquals(0, b.reportAgain(List.of(row(HostStatus.CHECKED, STEALER), row("mail.example.com", HostStatus.CHECKED))));
        assertEquals(0, b.reportAgain(List.of(row(HostStatus.CHECKED, STEALER))));
        assertEquals(List.of("existing https://vpn.example.com/", "existing https://vpn.example.com/"),
                calls.stream().filter(c -> c.startsWith("existing")).toList());
        assertEquals(List.of(P + STEALER), added);
    }

    @Test
    void aHostWithEverythingCreatedIsNotLookedUpAgain() {
        BurpIssues b = issues();
        b.report(row(HostStatus.CHECKED, STEALER));
        calls.clear();
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of("scope https://vpn.example.com/"), calls);
    }

    @Test
    void issuesAlreadyInBurpAreRememberedAndNotLookedUpAgain() {
        existing.add(P + STEALER);
        BurpIssues b = issues();
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER)));
        calls.clear();
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of("scope https://vpn.example.com/"), calls);
    }

    @Test
    void reportAllCreatesWhatBecameDueAfterAScopeChange() {
        inScope = false;
        BurpIssues b = issues();
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of(), added);
        inScope = true;
        assertEquals(1, b.reportAll(List.of(row(HostStatus.CHECKED, STEALER), row(HostStatus.CLEAN))));
        assertEquals(List.of(P + STEALER), added);
    }

    @Test
    void anIssueBurpRefusesIsLoggedAndTheRestStillCount() {
        refused = P + STEALER;
        BurpIssues b = issues();
        assertEquals(1, b.report(row(HostStatus.CHECKED, STEALER, WORK)));
        assertEquals(List.of(P + WORK), added);
        assertEquals(List.of("logToError Hirdman Radar: issue \"" + P + STEALER + "\" for vpn.example.com could not be created"),
                errors);
        assertEquals("Burp says no", causes.get(0).getMessage());
        refused = null;
        assertEquals(1, b.report(row(HostStatus.CHECKED, STEALER, WORK)), "a refused issue is tried again");
    }

    @Test
    void aFailedLookupIsLoggedAndNothingIsAdded() {
        lookupFails = true;
        BurpIssues b = issues();
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of(), added);
        assertEquals(List.of("logToError Hirdman Radar: issues for vpn.example.com could not be created"), errors);
        assertEquals("lookup failed", causes.get(0).getMessage());
        // The next report looks again, so an issue Burp already has is not made twice.
        lookupFails = false;
        existing.add(P + STEALER);
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of(), added);
    }

    @Test
    void issueAlreadyInTheSiteMapIsSkipped() {
        existing.add(P + STEALER);
        assertEquals(1, issues().report(row(HostStatus.CHECKED, STEALER, WORK)));
        assertEquals(List.of(P + WORK), added);
    }

    @Test
    void outOfScopeHostIsSkipped() {
        inScope = false;
        assertEquals(0, issues().report(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of(), added);
    }

    @Test
    void rowWithoutFindingsAsksBurpNothing() {
        BurpIssues b = issues();
        assertEquals(0, b.report(row(HostStatus.NOT_CHECKED)));
        assertEquals(0, b.report(row(HostStatus.CLEAN)));
        assertEquals(List.of(), calls);
    }

    @Test
    void specValuesMapToBurpEnums() {
        assertEquals(AuditIssueSeverity.HIGH, BurpIssues.severity(spec("high", "certain")));
        assertEquals(AuditIssueSeverity.MEDIUM, BurpIssues.severity(spec("medium", "firm")));
        assertEquals(AuditIssueSeverity.LOW, BurpIssues.severity(spec("low", "tentative")));
        assertEquals(AuditIssueSeverity.INFORMATION, BurpIssues.severity(spec("information", "tentative")));
        assertEquals(AuditIssueConfidence.CERTAIN, BurpIssues.confidence(spec("high", "certain")));
        assertEquals(AuditIssueConfidence.FIRM, BurpIssues.confidence(spec("high", "firm")));
        assertEquals(AuditIssueConfidence.TENTATIVE, BurpIssues.confidence(spec("high", "tentative")));
    }

    static IssueSpec spec(String severity, String confidence) {
        return new IssueSpec("n", "", "", "https://a.example.com/", severity, confidence, "");
    }

    static List<String> names(List<AuditIssue> issues) {
        return issues.stream().map(AuditIssue::name).toList();
    }

    @Test
    void theScannerGetsTheMissingIssuesAndTheSiteMapPathThenSkipsThem() {
        BurpIssues b = issues();
        assertEquals(List.of(P + STEALER, P + WORK), names(b.forScan(row(HostStatus.CHECKED, STEALER, WORK))));
        assertEquals(List.of(), added, "the scanner adds what the check returns");
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER, WORK)));
        assertEquals(List.of(), names(b.forScan(row(HostStatus.CHECKED, STEALER, WORK))));
        assertEquals(List.of(), added);
    }

    @Test
    void theScannerSkipsIssuesTheSiteMapPathOrBurpAlreadyHas() {
        existing.add(P + STEALER);
        BurpIssues b = issues();
        assertEquals(List.of(P + WORK), names(b.forScan(row(HostStatus.CHECKED, STEALER, WORK))));
        BurpIssues c = issues();
        existing.clear();
        assertEquals(1, c.report(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of(P + WORK), names(c.forScan(row(HostStatus.CHECKED, STEALER, WORK))));
    }

    @Test
    void theScannerFollowsTheScopeAndStatusRules() {
        inScope = false;
        BurpIssues b = issues();
        assertEquals(List.of(), b.forScan(row(HostStatus.CHECKED, STEALER)));
        assertEquals(List.of(), b.forScan(row(HostStatus.NOT_CHECKED)));
        options = new IssueOptions(false, true, Risk.LOW, null);
        assertEquals(List.of(P + STEALER), names(b.forScan(row(HostStatus.CHECKED, STEALER))),
                "a scan is the user's own request, like the row menu: the auto option does not apply");
    }

    @Test
    void aFailedLookupGivesTheScannerNothing() {
        lookupFails = true;
        assertEquals(List.of(), issues().forScan(row(HostStatus.CHECKED, STEALER)));
        assertEquals(1, errors.size());
    }

    @Test
    void burpIsAskedOnlyForTheIssuesOfEachHostOncePerSession() {
        // All issues of a big project would be loaded at once; a prefix lookup per host loads only its own.
        others.add(issue(P + WORK, "https://VPN.example.com:443/"));
        others.add(issue(P + STEALER, "https://other.example.com/"));
        others.add(issue("Cleartext submission of password", "https://vpn.example.com/"));
        others.add(issue(P + STEALER, "not a url"));
        BurpIssues b = issues();
        assertEquals(1, b.report(row(HostStatus.CHECKED, STEALER, WORK)));
        assertEquals(List.of(P + STEALER), added);
        assertEquals(2, b.report(row("mail.example.com", HostStatus.CHECKED, STEALER, WORK)));
        assertEquals(0, b.report(row("other.example.com", HostStatus.CHECKED, STEALER)));
        assertEquals(0, b.report(row(HostStatus.CHECKED, STEALER, WORK)));
        // The fake answers every lookup with all issues, so other.example.com's was known already.
        assertEquals(List.of("existing https://vpn.example.com/", "existing https://mail.example.com/"),
                calls.stream().filter(c -> c.startsWith("existing")).toList());
    }
}
