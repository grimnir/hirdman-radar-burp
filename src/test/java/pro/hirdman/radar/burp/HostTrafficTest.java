package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.sitemap.SiteMap;
import burp.api.montoya.sitemap.SiteMapFilter;
import burp.api.montoya.sitemap.SiteMapNode;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class HostTrafficTest {

    final List<String> asked = new ArrayList<>();
    final Set<String> inSiteMap = new HashSet<>();
    final Set<String> rows = new HashSet<>(Set.of("a.example.com", "b.example.com", "c.example.com"));
    final List<Duration> delays = new ArrayList<>();
    final List<Runnable> queued = new ArrayList<>();
    final AtomicLong nanos = new AtomicLong(1_000);
    long walkMillis;
    int changes;
    boolean throwOnChange;
    final Set<String> failing = new HashSet<>();
    final List<String> lines = new ArrayList<>();
    final List<String> failures = new ArrayList<>();
    final HostTraffic traffic = new HostTraffic((host, stop) -> {
        asked.add(host);
        if (failing.contains(host)) {
            throw new IllegalStateException("broken " + host);
        }
        nanos.addAndGet(Duration.ofMillis(walkMillis).toNanos());
        return inSiteMap.contains(host);
    }, rows::contains, (task, delay) -> {
        delays.add(delay);
        queued.add(task);
    }, () -> {
        changes++;
        if (throwOnChange) {
            throw new IllegalStateException("redraw");
        }
    }, lines::add, (m, e) -> failures.add(m + ": " + e.getMessage()), nanos::get);

    void runAll() {
        while (!queued.isEmpty()) {
            queued.remove(0).run();
        }
    }

    @Test
    void unknownUntilLookedUp() {
        assertNull(traffic.traffic("a.example.com"));
    }

    @Test
    void oneHostPerTaskWithAPauseBetween() {
        inSiteMap.add("b.example.com");
        traffic.lookUp(List.of("a.example.com", "b.example.com", "c.example.com"));
        assertEquals(1, queued.size());
        queued.remove(0).run();
        assertEquals(List.of("a.example.com"), asked);
        assertEquals(1, queued.size(), "the next host is a task of its own");
        assertEquals(List.of(HostTraffic.PAUSE, HostTraffic.PAUSE), delays);
        runAll();
        assertEquals(List.of("a.example.com", "b.example.com", "c.example.com"), asked);
        assertEquals(Boolean.FALSE, traffic.traffic("a.example.com"));
        assertEquals(Boolean.TRUE, traffic.traffic("b.example.com"));
        assertEquals(Boolean.FALSE, traffic.traffic("c.example.com"));
        assertEquals(3, changes);
    }

    @Test
    void aSlowWalkLengthensThePause() {
        walkMillis = 301;
        traffic.lookUp(List.of("a.example.com", "b.example.com"));
        queued.remove(0).run();
        assertEquals(HostTraffic.SLOW_PAUSE, delays.get(delays.size() - 1));
        walkMillis = 300;
        queued.remove(0).run();
        assertEquals(1, delays.stream().filter(HostTraffic.SLOW_PAUSE::equals).count());
    }

    @Test
    void aHostIsLookedUpOnce() {
        traffic.lookUp(List.of("a.example.com", "a.example.com"));
        traffic.lookUp(List.of("a.example.com"));
        runAll();
        assertEquals(List.of("a.example.com"), asked);
    }

    @Test
    void trafficThatArrivesMarksTheHostAtOnce() {
        traffic.lookUp(List.of("a.example.com"));
        runAll();
        assertEquals(Boolean.FALSE, traffic.traffic("a.example.com"));
        int before = changes;
        traffic.seen("a.example.com");
        assertEquals(Boolean.TRUE, traffic.traffic("a.example.com"));
        assertEquals(before + 1, changes);
        traffic.seen("a.example.com");
        assertEquals(before + 1, changes, "once per host");
    }

    @Test
    void trafficOfAHostWithoutARowIsNotKept() {
        traffic.seen("other.example.net");
        assertNull(traffic.traffic("other.example.net"));
        assertEquals(0, changes);
    }

    @Test
    void trafficBeforeTheLookupSavesTheLookup() {
        traffic.seen("a.example.com");
        traffic.lookUp(List.of("a.example.com"));
        runAll();
        assertEquals(List.of(), asked);
        assertEquals(Boolean.TRUE, traffic.traffic("a.example.com"));
    }

    @Test
    void hostNamesAreMatchedInLowerCase() {
        traffic.seen("A.Example.com");
        assertEquals(Boolean.TRUE, traffic.traffic("a.example.com"));
    }

    @Test
    void afterCloseNothingIsAskedOrKept() {
        traffic.lookUp(List.of("a.example.com", "b.example.com"));
        Runnable first = queued.remove(0);
        traffic.close();
        first.run();
        traffic.seen("c.example.com");
        traffic.lookUp(List.of("c.example.com"));
        runAll();
        assertEquals(List.of(), asked);
        assertNull(traffic.traffic("c.example.com"));
        assertTrue(queued.isEmpty());
    }

    @Test
    void theSiteMapLookupAsksOnlyForTheHostAndLoadsItemsOfIt() {
        List<String> loaded = new ArrayList<>();
        SiteMap map = fake(SiteMap.class, (m, a) -> {
            SiteMapFilter f = (SiteMapFilter) a[0];
            for (String url : List.of("https://other.example.com/", "https://a.example.com/", "http://a.example.com:8080/x",
                    "https://a.example.com/login", "https://aa.example.com/", "https://a.example.com/b")) {
                f.matches(fake(SiteMapNode.class, (nm, na) -> {
                    if (nm.equals("url")) {
                        return url;
                    }
                    loaded.add(url);
                    return fake(HttpRequestResponse.class, Map.of("hasResponse", url.endsWith("login")));
                }));
            }
            return List.of();
        });
        assertTrue(HostTraffic.inSiteMap(map, "a.example.com", () -> false));
        // The plugin's own entry has no response, the next item has one, and then the host is settled.
        assertEquals(List.of("https://a.example.com/", "http://a.example.com:8080/x", "https://a.example.com/login"), loaded);
        assertFalse(HostTraffic.inSiteMap(fake(SiteMap.class, (m, a) -> List.of()), "a.example.com", () -> false));
    }

    @Test
    void aLookupThatThrowsLeavesTheNextHostsToBeLookedUp() {
        failing.add("a.example.com");
        traffic.lookUp(List.of("a.example.com", "b.example.com"));
        while (!queued.isEmpty()) {
            try {
                queued.remove(0).run();
            } catch (IllegalStateException e) {
                // The Burp thread logs it.
            }
        }
        assertEquals(List.of("a.example.com", "b.example.com"), asked);
        assertNull(traffic.traffic("a.example.com"));
        assertEquals(Boolean.FALSE, traffic.traffic("b.example.com"));
        traffic.lookUp(List.of("c.example.com"));
        assertEquals(1, queued.size(), "a later batch is still scheduled");
    }

    @Test
    void anItemThatCannotBeReadDoesNotEndTheWalkAndAClosedWatcherStopsIt() {
        List<String> loaded = new ArrayList<>();
        boolean[] stop = {false};
        SiteMap map = fake(SiteMap.class, (m, a) -> {
            SiteMapFilter f = (SiteMapFilter) a[0];
            for (String url : List.of("https://a.example.com/bad", "https://a.example.com/ok", "https://a.example.com/late")) {
                f.matches(fake(SiteMapNode.class, (nm, na) -> {
                    if (nm.equals("url")) {
                        return url;
                    }
                    loaded.add(url);
                    if (url.endsWith("bad")) {
                        throw new IllegalStateException("broken");
                    }
                    stop[0] = true;
                    return fake(HttpRequestResponse.class, Map.of("hasResponse", false));
                }));
            }
            return List.of();
        });
        assertFalse(HostTraffic.inSiteMap(map, "a.example.com", () -> stop[0]));
        assertEquals(List.of("https://a.example.com/bad", "https://a.example.com/ok"), loaded);
    }

    @Test
    void aRedrawThatThrowsNeitherHidesTheLookupNorStopsTheNextHosts() {
        throwOnChange = true;
        traffic.lookUp(List.of("a.example.com", "b.example.com"));
        runAll();
        assertEquals(List.of("a.example.com", "b.example.com"), asked);
        assertEquals(Boolean.FALSE, traffic.traffic("b.example.com"));
    }

    @Test
    void aRedrawThatThrowsIsLoggedOnceNotOnEveryLookup() {
        throwOnChange = true;
        traffic.lookUp(List.of("a.example.com", "b.example.com", "c.example.com"));
        runAll();
        assertEquals(3, changes);
        assertEquals(List.of("Hirdman Radar: the Traffic column could not be redrawn: redraw"), failures);
        assertEquals(List.of(), lines);
    }
}
