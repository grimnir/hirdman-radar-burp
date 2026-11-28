package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.jobs.Job;
import pro.hirdman.radar.jobs.JobKind;
import pro.hirdman.radar.jobs.JobQueue;
import pro.hirdman.radar.jobs.JobRunner;
import pro.hirdman.radar.jobs.MetaGate;
import pro.hirdman.radar.jobs.Sleeper;
import pro.hirdman.radar.jobs.TestJobs;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.traffic.NewHostBatcher;

class TrafficWatcherTest {

    static final Instant T0 = Instant.parse("2026-11-17T12:00:00Z");

    // An invalid server makes every queued job fail at once, so nothing reaches the network.
    final JobRunner runner = new JobRunner(() -> null, new ResultStore(), new MetaGate(), Sleeper.real(), this::runOptions,
            e -> { }, e -> { });
    /** While set, the queue's worker waits in its job, so the job stays queued. */
    volatile java.util.concurrent.CountDownLatch hold;

    JobRunner.RunOptions runOptions() {
        java.util.concurrent.CountDownLatch h = hold;
        if (h != null) {
            try {
                h.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return new JobRunner.RunOptions(null, "test", false, 5, true);
    }
    final JobQueue queue = new JobQueue(runner, j -> { }, TestJobs.timer());
    final AtomicBoolean enabled = new AtomicBoolean(true);
    final List<String> errors = new CopyOnWriteArrayList<>();

    final List<Throwable> causes = new CopyOnWriteArrayList<>();

    /** Burp's logToError(String, Throwable): the message and its cause apart. */
    void error(String message, Throwable cause) {
        errors.add(message);
        causes.add(cause);
    }
    final RequestToBeSentAction sent = fake(RequestToBeSentAction.class, Map.of());
    final ResponseReceivedAction received = fake(ResponseReceivedAction.class, Map.of());
    final List<Object> passed = new CopyOnWriteArrayList<>();
    final List<HttpResponseReceived> looked = new CopyOnWriteArrayList<>();
    java.util.function.Consumer<HttpResponseReceived> responses = looked::add;
    NewHostBatcher batcher = new NewHostBatcher(Duration.ofSeconds(60), Duration.ofHours(24), h -> Optional.empty(),
            () -> "scan.hirdman.pro");
    TrafficWatcher watcher;
    final RequestToBeSentAction dropped = fake(RequestToBeSentAction.class, Map.of());
    String serverUrl = "https://scan.hirdman.pro";
    final OwnRequests own = new OwnRequests(() -> serverUrl);
    final AtomicBoolean paused = new AtomicBoolean();
    final List<Boolean> waiting = new CopyOnWriteArrayList<>();
    /** The watcher's clock for repeated failures, in nanoseconds. */
    final java.util.concurrent.atomic.AtomicLong nanos = new java.util.concurrent.atomic.AtomicLong(1_000);

    TrafficWatcher watcher() {
        if (watcher == null) {
            watcher = new TrafficWatcher(batcher, enabled::get, queue, errors::add, this::error, r -> responses.accept(r), r -> {
                passed.add(r);
                return sent;
            }, r -> {
                passed.add(r);
                return received;
            }, nanos::get, TestJobs.timer(), own, () -> dropped, paused::get, waiting::add);
        }
        return watcher;
    }

    @AfterEach
    void tearDown() {
        if (watcher != null) {
            watcher.close();
        }
        queue.shutdown();
    }

    /** A request of {@code tool} to {@code host}:{@code port} with the given path and header names. */
    static HttpRequestToBeSent to(ToolType tool, String host, int port, boolean secure, String path, String... headerNames) {
        ToolSource source = fake(ToolSource.class, (m, a) -> switch (m) {
            case "toolType" -> tool;
            case "isFromTool" -> Arrays.asList((ToolType[]) a[0]).contains(tool);
            default -> Fakes.DEFAULT;
        });
        HttpService service = fake(HttpService.class, Map.of("host", host, "port", port, "secure", secure));
        List<burp.api.montoya.http.message.HttpHeader> headers = Arrays.stream(headerNames)
                .map(n -> fake(burp.api.montoya.http.message.HttpHeader.class, Map.of("name", n, "value", "v"))).toList();
        return fake(HttpRequestToBeSent.class, Map.of("toolSource", source, "httpService", service, "path", path,
                "headers", headers, "isInScope", false));
    }

    static HttpRequestToBeSent radarCall(String... headerNames) {
        return to(ToolType.EXTENSIONS, "scan.hirdman.pro", 443, true, "/api/v1/jobs", headerNames);
    }

    static HttpRequestToBeSent request(String host, boolean inScope, ToolType tool) {
        return request(host, inScope, tool, new java.util.concurrent.atomic.AtomicInteger());
    }

    static HttpRequestToBeSent request(String host, boolean inScope, ToolType tool,
            java.util.concurrent.atomic.AtomicInteger scopeAsked) {
        ToolSource source = fake(ToolSource.class, (m, a) -> switch (m) {
            case "toolType" -> tool;
            case "isFromTool" -> Arrays.asList((ToolType[]) a[0]).contains(tool);
            default -> Fakes.DEFAULT;
        });
        HttpService service = fake(HttpService.class, Map.of("host", host));
        return fake(HttpRequestToBeSent.class, (m, a) -> switch (m) {
            case "toolSource" -> source;
            case "httpService" -> service;
            case "isInScope" -> {
                scopeAsked.incrementAndGet();
                yield inScope;
            }
            default -> Fakes.DEFAULT;
        });
    }

    @Test
    void aRequestThatCannotBeReadStillPassesAndIsLoggedOnce() {
        HttpRequestToBeSent broken = fake(HttpRequestToBeSent.class, (m, a) -> {
            throw new IllegalStateException("broken " + m);
        });
        assertSame(sent, watcher().handleHttpRequestToBeSent(broken));
        assertSame(sent, watcher().handleHttpRequestToBeSent(broken));
        assertEquals(List.of(broken, broken), passed);
        assertEquals(List.of("Hirdman Radar: traffic check skipped a request"), errors);
        assertEquals("broken toolSource", causes.get(0).getMessage());
    }

    static HttpResponseReceived response(ToolType tool) {
        ToolSource source = fake(ToolSource.class, (m, a) -> switch (m) {
            case "isFromTool" -> Arrays.asList((ToolType[]) a[0]).contains(tool);
            default -> Fakes.DEFAULT;
        });
        return fake(HttpResponseReceived.class, Map.of("toolSource", source));
    }

    @Test
    void responsesAreLookedAtExceptTheRadarsOwnAndPassUnchanged() {
        enabled.set(false);
        HttpResponseReceived proxy = response(ToolType.PROXY);
        HttpResponseReceived own = response(ToolType.EXTENSIONS);
        assertSame(received, watcher().handleHttpResponseReceived(proxy));
        assertSame(received, watcher().handleHttpResponseReceived(own));
        assertEquals(List.of(proxy), looked);
        responses = r -> {
            throw new IllegalStateException("odd response");
        };
        assertSame(received, watcher().handleHttpResponseReceived(proxy));
        assertSame(received, watcher().handleHttpResponseReceived(proxy));
        assertEquals(List.of(proxy, own, proxy, proxy), passed);
        assertEquals(List.of("Hirdman Radar: login page check skipped a response"), errors);
        assertEquals("odd response", causes.get(0).getMessage());
    }

    @Test
    void requestsPassUnchanged() {
        HttpRequestToBeSent r = request("a.example.com", true, ToolType.PROXY);
        assertSame(sent, watcher().handleHttpRequestToBeSent(r));
        HttpResponseReceived resp = fake(HttpResponseReceived.class, Map.of());
        assertSame(received, watcher().handleHttpResponseReceived(resp));
        assertEquals(List.of(r, resp), passed);
    }

    @Test
    void inScopeHostsBecomeOneHostCheck() {
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY));
        watcher().handleHttpRequestToBeSent(request("b.example.com", true, ToolType.REPEATER));
        watcher().handleHttpRequestToBeSent(request("c.example.com", false, ToolType.PROXY));
        watcher().drainNow(T0);
        List<Job> jobs = queue.jobs();
        assertEquals(1, jobs.size());
        assertEquals(JobKind.CHECK_HOSTS, jobs.get(0).kind());
        assertEquals(List.of("a.example.com", "b.example.com"), jobs.get(0).hosts());
        assertEquals(null, jobs.get(0).domain());
        assertEquals("2 hosts", jobs.get(0).label());
    }

    @Test
    void extensionTrafficIsIgnored() {
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.EXTENSIONS));
        watcher().drainNow(T0);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void offCollectsAndQueuesNothing() {
        enabled.set(false);
        HttpRequestToBeSent r = request("a.example.com", true, ToolType.PROXY);
        assertSame(sent, watcher().handleHttpRequestToBeSent(r));
        enabled.set(true);
        watcher().drainNow(T0);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void turningOffDropsWhatWasCollected() {
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY));
        enabled.set(false);
        watcher().drainNow(T0);
        enabled.set(true);
        watcher().drainNow(T0.plusSeconds(60));
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void nothingNewQueuesNothing() {
        watcher().drainNow(T0);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void aFailedDrainIsLoggedAndTheWatcherGoesOn() {
        batcher = new NewHostBatcher(Duration.ofSeconds(60), Duration.ofHours(24), h -> {
            throw new IllegalStateException("store broke");
        }, () -> "scan.hirdman.pro");
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY));
        watcher().drainSafely(T0);
        assertEquals(List.of("Hirdman Radar: traffic check failed"), errors);
        assertEquals("store broke", causes.get(0).getMessage());
    }

    @Test
    void aDrainThatKeepsFailingIsLoggedOnceThenEveryTenMinutesAndItsEndOnce() {
        AtomicBoolean broken = new AtomicBoolean(true);
        batcher = new NewHostBatcher(Duration.ofSeconds(60), Duration.ofHours(24), h -> {
            if (broken.get()) {
                throw new IllegalStateException("store broke");
            }
            return Optional.empty();
        }, () -> "scan.hirdman.pro");
        for (int i = 0; i < 11; i++) {
            watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY));
            watcher().drainSafely(T0.plusSeconds(60L * i));
            nanos.addAndGet(Duration.ofMinutes(1).toNanos());
        }
        assertEquals(List.of("Hirdman Radar: traffic check failed",
                "Hirdman Radar: traffic check failed, still failing, 11 times"), errors);
        assertEquals(1, causes.size());
        broken.set(false);
        watcher().drainSafely(T0.plusSeconds(60L * 11));
        watcher().drainSafely(T0.plusSeconds(60L * 12));
        assertEquals("Hirdman Radar: traffic check works again", errors.get(2));
        assertEquals(3, errors.size());
    }

    @Test
    void aWatcherClosedBeforeItStartedNeverStarts() {
        // The watcher starts once saved results are loaded, which can come after unload.
        watcher().close();
        watcher().start();
        assertTrue(!watcher().running());
    }

    @Test
    void startAndCloseRunTheTimer() {
        watcher().start();
        assertTrue(watcher().running());
        watcher().close();
        assertTrue(!watcher().running());
        assertTrue(!TestJobs.timer().isShutdown(), "the timer is shared: unload shuts it down last");
    }

    @Test
    void intruderAndScannerResponsesAreNotLookedAt() {
        watcher().handleHttpResponseReceived(response(ToolType.INTRUDER));
        watcher().handleHttpResponseReceived(response(ToolType.SCANNER));
        assertEquals(List.of(), looked);
        HttpResponseReceived repeater = response(ToolType.REPEATER);
        watcher().handleHttpResponseReceived(repeater);
        assertEquals(List.of(repeater), looked);
    }

    @Test
    void sequencerResponsesAreNotLookedAt() {
        watcher().handleHttpResponseReceived(response(ToolType.SEQUENCER));
        assertEquals(List.of(), looked);
    }

    @Test
    void newHostsWaitWhileTheLastTrafficCheckIsUnfinished() throws Exception {
        hold = new java.util.concurrent.CountDownLatch(1);
        try {
            watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY));
            watcher().drainNow(T0);
            watcher().handleHttpRequestToBeSent(request("b.example.com", true, ToolType.PROXY));
            watcher().drainNow(T0.plusSeconds(60));
            assertEquals(1, queue.jobs().size(), "a check waiting for the hourly limit does not pile up others");
        } finally {
            hold.countDown();
        }
        Job first = queue.jobs().get(0);
        for (int i = 0; i < 500 && !first.state().finished(); i++) {
            Thread.sleep(10);
        }
        watcher().drainNow(T0.plusSeconds(120));
        // The first check failed (no server here), so its host goes out again with the new one.
        assertEquals(List.of(List.of("a.example.com"), List.of("b.example.com", "a.example.com")),
                queue.jobs().stream().map(Job::hosts).toList());
    }

    @Test
    void intruderScannerAndSequencerRequestsAreNotNoted() {
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        for (ToolType t : List.of(ToolType.INTRUDER, ToolType.SCANNER, ToolType.SEQUENCER)) {
            watcher().handleHttpRequestToBeSent(request("a.example.com", true, t, asked));
        }
        watcher().drainNow(T0);
        assertTrue(queue.jobs().isEmpty());
        assertEquals(0, asked.get());
    }

    @Test
    void aHostNotedOnceIsNotAskedAboutScopeAgainUntilTheNextDrain() {
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        for (int i = 0; i < 5; i++) {
            watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY, asked));
        }
        assertEquals(1, asked.get());
        watcher().drainNow(T0);
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY, asked));
        assertEquals(2, asked.get());
    }

    @Test
    void outOfScopeRequestsAreAskedEachTime() {
        // Scope can depend on the path, so a host seen out of scope once may be in scope on its next request.
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        watcher().handleHttpRequestToBeSent(request("a.example.com", false, ToolType.PROXY, asked));
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY, asked));
        assertEquals(2, asked.get());
        watcher().drainNow(T0);
        assertEquals(List.of(List.of("a.example.com")), queue.jobs().stream().map(Job::hosts).toList());
    }

    @Test
    void aCancelledTrafficCheckIsNotSentAgainUntilItsHostsShowUp() throws Exception {
        hold = new java.util.concurrent.CountDownLatch(1);
        Job first;
        try {
            watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY));
            watcher().drainNow(T0);
            first = queue.jobs().get(0);
            queue.cancel(first);
        } finally {
            hold.countDown();
        }
        watcher().drainNow(T0.plusSeconds(60));
        assertEquals(1, queue.jobs().size());
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY));
        watcher().drainNow(T0.plusSeconds(120));
        assertEquals(List.of(List.of("a.example.com"), List.of("a.example.com")), queue.jobs().stream().map(Job::hosts).toList());
    }

    @Test
    void aRadarCallWithTheTargetsCookieIsDroppedAndCounted() {
        HttpRequestToBeSent r = radarCall("Host", "User-Agent", "Accept", "Content-Type", "Cookie");
        assertSame(dropped, watcher().handleHttpRequestToBeSent(r));
        assertEquals(1, own.drops());
        assertEquals("Cookie", own.lastCredentials());
        assertEquals(List.of(), passed, "a dropped request is not passed on");
    }

    @Test
    void aRadarCallWithoutCredentialsContinues() {
        HttpRequestToBeSent r = radarCall("Host", "User-Agent", "Accept", "Accept-Encoding", "Content-Type", "X-Bug-Bounty");
        assertSame(sent, watcher().handleHttpRequestToBeSent(r));
        assertEquals(0, own.drops());
        assertEquals(List.of(r), passed);
    }

    @Test
    void onlyTheRadarsOwnCallsToItsServerAreDropped() {
        // Another tool, another host, another port, plain http, or a path outside /api/v1/: all continue.
        List<HttpRequestToBeSent> others = List.of(
                to(ToolType.PROXY, "scan.hirdman.pro", 443, true, "/api/v1/jobs", "Cookie"),
                to(ToolType.EXTENSIONS, "target.example.com", 443, true, "/api/v1/jobs", "Cookie"),
                to(ToolType.EXTENSIONS, "scan.hirdman.pro", 8443, true, "/api/v1/jobs", "Cookie"),
                to(ToolType.EXTENSIONS, "scan.hirdman.pro", 443, false, "/api/v1/jobs", "Cookie"),
                to(ToolType.EXTENSIONS, "scan.hirdman.pro", 443, true, "/other", "Cookie"));
        for (HttpRequestToBeSent r : others) {
            assertSame(sent, watcher().handleHttpRequestToBeSent(r));
        }
        assertEquals(0, own.drops());
    }

    @Test
    void theServerUrlOfTheMomentDecidesAndAnOddOneDropsNothing() {
        serverUrl = "https://scan.example.org:8443";
        assertSame(dropped, watcher().handleHttpRequestToBeSent(
                to(ToolType.EXTENSIONS, "SCAN.example.org", 8443, true, "/api/v1/meta", "Authorization")));
        serverUrl = "not a url";
        assertSame(sent, watcher().handleHttpRequestToBeSent(radarCall("Cookie")));
        assertEquals(1, own.drops());
    }

    @Test
    void aRequestThatCannotBeReadContinuesAndIsLoggedOnce() {
        HttpRequestToBeSent broken = fake(HttpRequestToBeSent.class, (m, a) -> {
            throw new IllegalStateException("broken " + m);
        });
        assertSame(sent, watcher().handleHttpRequestToBeSent(broken));
        assertEquals(0, own.drops());
    }

    @Test
    void burpAiResponsesAreNotLookedAtButItsHostsAreNoted() {
        watcher().handleHttpResponseReceived(response(ToolType.BURP_AI));
        assertEquals(List.of(), looked);
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.BURP_AI));
        watcher().drainNow(T0);
        assertEquals(List.of(List.of("a.example.com")), queue.jobs().stream().map(Job::hosts).toList());
    }

    @Test
    void whilePausedNothingIsSentAndTheHostsStayForTheNextDrain() {
        watcher().handleHttpRequestToBeSent(request("a.example.com", true, ToolType.PROXY));
        paused.set(true);
        watcher().drainNow(T0);
        watcher().drainNow(T0.plusSeconds(60));
        assertTrue(queue.jobs().isEmpty());
        assertEquals(List.of(true), waiting, "the tab hears of the wait once");
        paused.set(false);
        watcher().drainNow(T0.plusSeconds(120));
        assertEquals(List.of(List.of("a.example.com")), queue.jobs().stream().map(Job::hosts).toList());
        assertEquals(List.of(true, false), waiting);
    }

    @Test
    void theWaitIsNotShownWhileTheWatchIsOffAndItsStateIsNotAskedThen() {
        enabled.set(false);
        paused.set(true);
        watcher().drainNow(T0);
        assertEquals(List.of(), waiting);
    }

    @Test
    void theHeadersTheClientSendsNeverMakeItsOwnCallDropped() throws Exception {
        // Guards against a future own header whose name matches the credential pattern.
        java.util.Set<String> names = new java.util.LinkedHashSet<>();
        pro.hirdman.radar.api.Transport recording = (m, u, h, b, t) -> {
            names.addAll(h.keySet());
            String answer = u.getPath().equals("/api/v1/jobs") ? "{\"job_id\":\"j1\"}" : "{}";
            return new pro.hirdman.radar.api.Reply(200, Map.of(), answer);
        };
        pro.hirdman.radar.api.RadarClient c = new pro.hirdman.radar.api.RadarClient(
                pro.hirdman.radar.api.ConnectionSettings.of("https://scan.hirdman.pro"), recording);
        try {
            c.meta();
        } catch (pro.hirdman.radar.api.ApiException e) {
            // The answer is not the point, only the headers sent.
        }
        try {
            c.startJob(pro.hirdman.radar.api.JobRequest.ofDomain("example.com", false));
        } catch (pro.hirdman.radar.api.ApiException e) {
            // Same.
        }
        assertTrue(names.containsAll(List.of("User-Agent", "Accept", "Accept-Encoding", "Content-Type")), names.toString());
        List<String> sentNames = new ArrayList<>(List.of("Host", "Content-Length", "Connection"));
        sentNames.addAll(names);
        assertSame(sent, watcher().handleHttpRequestToBeSent(radarCall(sentNames.toArray(String[]::new))));
        assertEquals(0, own.drops());
    }

    @Test
    void anIpv6ServerUrlMatchesTheServiceHostWithOrWithoutBrackets() {
        serverUrl = "http://[::1]:8080";
        assertSame(dropped, watcher().handleHttpRequestToBeSent(to(ToolType.EXTENSIONS, "::1", 8080, false, "/api/v1/meta", "Cookie")));
        assertSame(dropped, watcher().handleHttpRequestToBeSent(to(ToolType.EXTENSIONS, "[::1]", 8080, false, "/api/v1/meta", "Cookie")));
    }

    @Test
    void everyHostBurpSendsToIsReportedExceptTheExtensions() {
        List<String> hosts = new java.util.ArrayList<>();
        watcher().onHost(hosts::add);
        enabled.set(false);
        watcher().handleHttpRequestToBeSent(request("a.example.com", false, ToolType.PROXY));
        watcher().handleHttpRequestToBeSent(request("b.example.com", false, ToolType.REPEATER));
        watcher().handleHttpRequestToBeSent(request("c.example.com", false, ToolType.SCANNER));
        watcher().handleHttpRequestToBeSent(request("d.example.com", false, ToolType.EXTENSIONS));
        assertEquals(List.of("a.example.com", "b.example.com", "c.example.com"), hosts);
    }

    @Test
    void theOwnRequestsThatAreDroppedAreNotReported() {
        List<String> hosts = new java.util.ArrayList<>();
        watcher().onHost(hosts::add);
        assertSame(dropped, watcher().handleHttpRequestToBeSent(radarCall("X-API-Key")));
        assertEquals(List.of(), hosts);
    }

    @Test
    void aFailingListenerNeverStopsARequest() {
        watcher().onHost(h -> {
            throw new IllegalStateException("broken");
        });
        assertSame(sent, watcher().handleHttpRequestToBeSent(request("a.example.com", false, ToolType.PROXY)));
        assertEquals(List.of("Hirdman Radar: traffic check skipped a request"), errors);
    }
}
