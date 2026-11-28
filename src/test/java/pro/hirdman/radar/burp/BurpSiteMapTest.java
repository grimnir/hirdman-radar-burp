package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.sitemap.SiteMap;
import burp.api.montoya.sitemap.SiteMapFilter;
import burp.api.montoya.sitemap.SiteMapNode;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.ResultStore;

class BurpSiteMapTest {

    @Test
    void inScopeHostsWalkTheSiteMapWithoutLoadingIt() {
        List<String> urls = List.of("https://a.example.com/", "https://a.example.com/login", "http://B.example.com:8080/x",
                "https://b.example.com/", "https://out.example.com/", "https://c.example.com/admin", "https://c.example.com/", "not a url",
                "https:///x", "https://:8080/x");
        Set<String> inScope = Set.of("https://a.example.com/login", "http://B.example.com:8080/x", "https://c.example.com/admin",
                "https://:8080/x");
        List<Boolean> matched = new ArrayList<>();
        SiteMap map = fake(SiteMap.class, (m, a) -> {
            SiteMapFilter f = (SiteMapFilter) a[0];
            urls.forEach(u -> matched.add(f.matches(fake(SiteMapNode.class, Map.of("url", u)))));
            return List.of();
        });
        List<String> asked = new ArrayList<>();
        List<String> hosts = BurpSiteMap.inScopeHosts(map, u -> {
            asked.add(u);
            return inScope.contains(u);
        });
        assertEquals(List.of("a.example.com", "b.example.com", "c.example.com"), hosts);
        assertTrue(matched.stream().noneMatch(b -> b), "the filter must not load any item");
        // A host already found in scope is not asked again.
        assertEquals(List.of("https://a.example.com/", "https://a.example.com/login", "http://B.example.com:8080/x",
                "https://out.example.com/", "https://c.example.com/admin"), asked);
    }

    @Test
    void scopeIsAskedAfterTheWalkForOneUrlPerPathSegment() {
        List<String> urls = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            urls.add("https://big.example.com/static/" + i + ".png");
            urls.add("https://cdn.example.net/js/" + i + ".js");
        }
        urls.add("https://big.example.com/app/home");
        for (int i = 0; i < 40; i++) {
            urls.add("https://many.example.com/s" + i + "/x");
        }
        boolean[] walking = {false};
        SiteMap map = fake(SiteMap.class, (m, a) -> {
            SiteMapFilter f = (SiteMapFilter) a[0];
            walking[0] = true;
            urls.forEach(u -> f.matches(fake(SiteMapNode.class, Map.of("url", u))));
            walking[0] = false;
            return List.of();
        });
        List<String> asked = new ArrayList<>();
        List<String> hosts = BurpSiteMap.inScopeHosts(map, u -> {
            assertFalse(walking[0], "Burp holds its site map lock during the walk");
            asked.add(u);
            return u.startsWith("https://big.example.com/app/") || u.equals("https://many.example.com/s39/x");
        });
        assertEquals(List.of("big.example.com"), hosts);
        assertEquals(List.of("https://big.example.com/static/0.png", "https://big.example.com/app/home"),
                asked.stream().filter(u -> u.contains("big.")).toList());
        assertEquals(List.of("https://cdn.example.net/js/0.js"), asked.stream().filter(u -> u.contains("cdn.")).toList());
        assertEquals(BurpSiteMap.SAMPLES, asked.stream().filter(u -> u.contains("many.")).count());
    }

    static final String OFF = "Hirdman Radar: Burp's site map did not take a host, so found hosts stay in the plugin tab only";

    final List<String> urls = new ArrayList<>();
    final ResultStore store = new ResultStore();
    /** The note and colour of each entry that was marked. */
    final List<String> marks = new ArrayList<>();
    final List<String> lookups = new ArrayList<>();
    final Set<String> present = new HashSet<>();
    final List<Object> added = new ArrayList<>();
    final List<String> errors = new ArrayList<>();
    final List<Throwable> causes = new ArrayList<>();
    boolean reject;

    BurpSiteMap siteMap() {
        SiteMap siteMap = fake(SiteMap.class, (m, a) -> {
            if (reject) {
                throw new IllegalArgumentException("no response");
            }
            added.add(a[0]);
            present.add(urls.get(urls.size() - 1));
            return null;
        });
        Logging logging = fake(Logging.class, (m, a) -> {
            if (m.equals("logToError") && a.length == 2 && a[0] instanceof String s && a[1] instanceof Throwable t) {
                errors.add(s);
                causes.add(t);
                return null;
            }
            return Fakes.DEFAULT;
        });
        MontoyaApi api = fake(MontoyaApi.class, Map.of("siteMap", siteMap, "logging", logging));
        return new BurpSiteMap(api, url -> inScope.test(url), url -> {
            urls.add(url);
            return fake(HttpRequestResponse.class, Map.of());
        }, store::peek, (entry, note, color) -> {
            marks.add(note + " / " + color);
            return entry;
        }, wanted -> {
            duringWalk.run();
            lookups.add(new java.util.TreeSet<>(wanted).toString());
            Set<String> hit = new HashSet<>(wanted);
            hit.retainAll(present);
            return hit;
        }, r -> executor.execute(r), (task, delay) -> {
            delays.add(delay);
            executor.execute(task);
        }, nanos::get);
    }

    /** What each batch waited for on the shared timer. */
    final List<java.time.Duration> delays = new ArrayList<>();
    /** The site map's clock, in nanoseconds; a walk advances it by {@link #walkMillis}. */
    final java.util.concurrent.atomic.AtomicLong nanos = new java.util.concurrent.atomic.AtomicLong(1_000);
    long walkMillis;
    java.util.concurrent.Executor executor = Runnable::run;
    java.util.function.Predicate<String> inScope = url -> true;
    Runnable duringWalk = () -> nanos.addAndGet(java.time.Duration.ofMillis(walkMillis).toNanos());

    @Test
    void aWalkInProgressDoesNotHoldUpNewHosts() throws Exception {
        // Found hosts come from the job thread, which must not wait while Burp's site map is walked.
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
        executor = r -> new Thread(r).start();
        BurpSiteMap map = siteMap();
        map.addFound(List.of("a.example.com"));
        assertTrue(walking.await(5, java.util.concurrent.TimeUnit.SECONDS));
        java.util.concurrent.CompletableFuture<Void> next =
                java.util.concurrent.CompletableFuture.runAsync(() -> map.addFound(List.of("b.example.com")));
        try {
            next.get(2, java.util.concurrent.TimeUnit.SECONDS);
        } finally {
            release.countDown();
        }
    }

    @Test
    void foundHostsGatherBeforeAWalk() {
        // During a scan a check arrives every second or so: one walk per few seconds, not one per host.
        List<Runnable> tasks = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.concurrent.ScheduledThreadPoolExecutor timer = new java.util.concurrent.ScheduledThreadPoolExecutor(1);
        try {
            BurpSiteMap map = new BurpSiteMap(fake(MontoyaApi.class, Map.of()), new ResultStore(), tasks::add, timer);
            map.addFound(List.of("a.example.com"));
            assertEquals(List.of(), tasks);
            assertEquals(1, timer.getQueue().size(), "the batch waits on the shared timer, not on a thread of its own");
            long delay = ((java.util.concurrent.Delayed) timer.getQueue().peek()).getDelay(java.util.concurrent.TimeUnit.SECONDS);
            assertTrue(delay > 25 && delay <= 30, String.valueOf(delay));
        } finally {
            timer.shutdownNow();
        }
    }

    @Test
    void aSlowWalkMakesFoundHostsGatherFiveMinutes() {
        // A large project: Burp's site map lock is held for the whole walk, so walk it far less often.
        walkMillis = 301;
        BurpSiteMap s = siteMap();
        s.addFound(List.of("a.example.com"));
        s.addFound(List.of("b.example.com"));
        walkMillis = 300;
        s.addFound(List.of("c.example.com"));
        s.addFound(List.of("d.example.com"));
        assertEquals(List.of(BurpSiteMap.GATHER, BurpSiteMap.SLOW_GATHER, BurpSiteMap.SLOW_GATHER, BurpSiteMap.GATHER), delays);
        assertEquals(java.time.Duration.ofMinutes(5), BurpSiteMap.SLOW_GATHER);
        assertEquals(java.time.Duration.ofMillis(300), BurpSiteMap.SLOW_WALK);
    }

    @Test
    void aFinishedJobWalksOnceForEverythingGathered() {
        List<Runnable> gathered = new ArrayList<>();
        List<Runnable> burp = new ArrayList<>();
        BurpSiteMap s = new BurpSiteMap(fake(MontoyaApi.class, Map.of("siteMap", fake(SiteMap.class, (m, a) -> null))),
                url -> true, url -> {
                    urls.add(url);
                    return fake(HttpRequestResponse.class, Map.of());
                }, store::peek, (entry, note, color) -> entry, wanted -> {
                    lookups.add(new java.util.TreeSet<>(wanted).toString());
                    return Set.of();
                }, burp::add, (task, delay) -> gathered.add(task), nanos::get);
        s.flush();
        assertEquals(List.of(), burp, "nothing gathered, nothing to walk");
        s.addFound(List.of("a.example.com"));
        s.addFound(List.of("b.example.com"));
        s.flush();
        assertEquals(1, burp.size());
        burp.remove(0).run();
        assertEquals(List.of("[https://a.example.com/, https://b.example.com/]"), lookups);
        // The gathering that was waiting finds nothing left, and a new host starts a gathering of its own.
        s.addFound(List.of("c.example.com"));
        assertEquals(2, gathered.size());
        gathered.remove(0).run();
        assertEquals(1, lookups.size());
        // The timer hands a gathering to the Burp thread itself.
        gathered.remove(0).run();
        assertEquals(List.of("[https://a.example.com/, https://b.example.com/]", "[https://c.example.com/]"), lookups);
    }

    @Test
    void afterUnloadNothingIsWalked() {
        // Unload cancels the jobs, and a cancelled job ends like any other: its end must not start a walk.
        List<Runnable> queued = new ArrayList<>();
        executor = queued::add;
        BurpSiteMap s = siteMap();
        s.addFound(List.of("a.example.com"));
        s.close();
        s.flush();
        s.addFound(List.of("b.example.com"));
        queued.forEach(Runnable::run);
        assertEquals(List.of(), lookups);
    }

    @Test
    void foundHostsOutOfScopeStayOutOfTheSiteMap() {
        // A Scan started on a site map branch would reach every host in it, in scope or not.
        inScope = url -> url.equals("https://a.example.com/");
        siteMap().addFound(List.of("a.example.com", "b.example.com"));
        assertEquals(List.of("https://a.example.com/"), urls);
        assertEquals(List.of("[https://a.example.com/]"), lookups);
    }

    @Test
    void nothingInScopeMeansNoWalk() {
        inScope = url -> false;
        siteMap().addFound(List.of("a.example.com"));
        assertEquals(List.of(), lookups);
    }

    @Test
    void aHostOutOfScopeIsTakenOnceItIsInScope() {
        inScope = url -> false;
        BurpSiteMap s = siteMap();
        s.addFound(List.of("a.example.com"));
        inScope = url -> true;
        s.addFound(List.of("a.example.com"));
        assertEquals(List.of("https://a.example.com/"), urls);
    }

    @Test
    void aScopeErrorCountsAsOutOfScope() {
        inScope = url -> {
            throw new IllegalStateException("scope broke");
        };
        siteMap().addFound(List.of("a.example.com"));
        assertEquals(List.of(), urls);
        assertEquals(List.of(), errors);
    }

    @Test
    void addSelectedIgnoresScope() {
        inScope = url -> false;
        assertEquals("Hirdman Radar: added 1 host to the site map", siteMap().addSelected(List.of("a.example.com")));
    }

    @Test
    void addsOneRootEntryPerHost() {
        siteMap().addFound(List.of("a.example.com", "b.example.com"));
        assertEquals(List.of("https://a.example.com/", "https://b.example.com/"), urls);
        assertEquals(2, added.size());
    }

    @Test
    void aHostAlreadyInTheSiteMapIsLeftAlone() {
        // Burp overwrites a matching item, so an entry without a response would replace real traffic.
        present.add("https://b.example.com/");
        siteMap().addFound(List.of("a.example.com", "b.example.com"));
        assertEquals(List.of("https://a.example.com/"), urls);
        assertEquals(List.of("[https://a.example.com/, https://b.example.com/]"), lookups, "one site map walk per batch");
    }

    @Test
    void eachHostIsLookedAtOncePerSession() {
        BurpSiteMap s = siteMap();
        s.addFound(List.of("a.example.com"));
        s.addFound(List.of("a.example.com"));
        assertEquals(List.of("[https://a.example.com/]"), lookups);
        assertEquals(1, added.size());
    }

    @Test
    void foundHostsWaitForTheBurpThreadAndGoInOneBatch() {
        List<Runnable> queued = new ArrayList<>();
        executor = queued::add;
        BurpSiteMap s = siteMap();
        s.addFound(List.of("a.example.com"));
        s.addFound(List.of("b.example.com"));
        assertEquals(List.of(), urls, "the caller never waits on Burp");
        assertEquals(1, queued.size());
        queued.remove(0).run();
        assertEquals(List.of("[https://a.example.com/, https://b.example.com/]"), lookups);
        assertEquals(List.of("https://a.example.com/", "https://b.example.com/"), urls);
        s.addFound(List.of("c.example.com"));
        assertEquals(1, queued.size());
    }

    @Test
    void siteMapRootsIgnoreThePathAndTheDefaultPort() {
        assertEquals("https://a.example.com/", BurpSiteMap.root("https://a.example.com/login?x=1"));
        assertEquals("https://a.example.com/", BurpSiteMap.root("https://A.example.com:443/"));
        assertEquals("https://a.example.com/", BurpSiteMap.root("https://a.example.com"));
        assertEquals(null, BurpSiteMap.root("http://a.example.com/"));
        assertEquals(null, BurpSiteMap.root("https://a.example.com:8443/"));
        assertEquals(null, BurpSiteMap.root("not a url"));
    }

    @Test
    void rejectedEntryTurnsTheFeatureOffWithOneError() {
        reject = true;
        BurpSiteMap s = siteMap();
        s.addFound(List.of("a.example.com", "b.example.com"));
        s.addFound(List.of("c.example.com"));
        assertEquals(List.of("https://a.example.com/"), urls);
        assertEquals(List.of(OFF), errors);
        assertEquals("no response", causes.get(0).getMessage());
    }

    @Test
    void addSelectedSaysWhatHappened() {
        present.add("https://b.example.com/");
        BurpSiteMap s = siteMap();
        assertEquals("Hirdman Radar: added 1 host to the site map, 1 host was there already",
                s.addSelected(List.of("a.example.com", "b.example.com")));
        assertEquals("Hirdman Radar: added 0 hosts to the site map, 2 hosts were there already",
                s.addSelected(List.of("a.example.com", "b.example.com")));
        present.clear();
        assertEquals("Hirdman Radar: added 2 hosts to the site map", s.addSelected(List.of("a.example.com", "b.example.com")));
    }

    @Test
    void addSelectedTriesEvenAfterAutomaticAddsWereTurnedOff() {
        reject = true;
        BurpSiteMap s = siteMap();
        s.addFound(List.of("a.example.com"));
        assertEquals("Hirdman Radar: Burp did not take the site map entries, see the Errors tab of this extension",
                s.addSelected(List.of("b.example.com")));
        assertEquals(2, errors.size());
        reject = false;
        assertEquals("Hirdman Radar: added 1 host to the site map", s.addSelected(List.of("c.example.com")));
    }

    void checked(String host, String severity, int stealer) {
        store.apply("example.com", new Check(false, host, 0, 0, 0, 0, stealer, true,
                severity == null ? List.of() : List.of(new Finding("k", severity, "tentative", "n", "d", "b", "r"))), Instant.EPOCH);
    }

    @Test
    void checkedHighAndMediumHostsGoInWithTheProxyNoteAndAColour() {
        checked("vpn.example.com", "high", 12);
        checked("mail.example.com", "medium", 0);
        siteMap().addFound(List.of("vpn.example.com", "mail.example.com"));
        assertEquals(List.of("Hirdman Radar: High risk, 12 infostealer records / RED", "Hirdman Radar: Medium risk / ORANGE"), marks);
        assertEquals(2, added.size());
    }

    @Test
    void otherHostsGoInPlain() {
        checked("low.example.com", "low", 0);
        checked("clean.example.com", null, 0);
        store.found("example.com", List.of("found.example.com"));
        siteMap().addFound(List.of("low.example.com", "clean.example.com", "found.example.com", "unknown.example.org"));
        assertEquals(List.of(), marks);
        assertEquals(4, added.size());
    }

    @Test
    void theRowMenuMarksToo() {
        checked("vpn.example.com", "high", 1);
        siteMap().addSelected(List.of("vpn.example.com"));
        assertEquals(List.of("Hirdman Radar: High risk, 1 infostealer record / RED"), marks);
    }

    @Test
    void anItemAlreadyInTheSiteMapIsNeverMarked() {
        checked("vpn.example.com", "high", 1);
        present.add("https://vpn.example.com/");
        siteMap().addFound(List.of("vpn.example.com"));
        assertEquals(List.of(), marks);
        assertEquals(List.of(), added);
    }
}
