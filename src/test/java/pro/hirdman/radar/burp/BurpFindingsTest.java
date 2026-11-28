package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

class BurpFindingsTest {

    static AuditIssue issue(String name, String baseUrl, AuditIssueSeverity severity) {
        return fake(AuditIssue.class, Map.of("name", name, "baseUrl", baseUrl, "severity", severity));
    }

    final List<String> walks = new ArrayList<>();
    final List<Duration> delays = new ArrayList<>();
    final List<Runnable> queued = new ArrayList<>();
    final Map<String, List<String>> domains = new java.util.HashMap<>(Map.of("example.com",
            List.of("a.example.com", "b.example.com"), "example.org", List.of("www.example.org")));
    List<AuditIssue> burp = new ArrayList<>();
    int changes;
    final List<String> errors = new ArrayList<>();
    final Set<String> known = new java.util.HashSet<>(Set.of("a.example.com", "b.example.com", "www.example.org"));
    final BurpFindings findings = new BurpFindings(roots -> {
        walks.add(new TreeSet<>(roots).toString());
        return burp;
    }, d -> domains.getOrDefault(d, List.of()), known::contains, (task, delay) -> {
        delays.add(delay);
        queued.add(task);
    }, () -> changes++, (m, e) -> errors.add(m));

    void runQueued() {
        while (!queued.isEmpty()) {
            queued.remove(0).run();
        }
    }

    @Test
    void aShownDomainIsWalkedOnceForAllItsHosts() {
        burp = List.of(issue("SQL injection", "https://a.example.com/", AuditIssueSeverity.HIGH),
                issue("XSS", "https://a.example.com/", AuditIssueSeverity.MEDIUM),
                issue("Weak cookie", "https://b.example.com/", AuditIssueSeverity.LOW));
        findings.shown("example.com");
        assertEquals(List.of(BurpFindings.SHOW_DELAY), delays);
        assertEquals(1, queued.size());
        assertEquals(-1, findings.count("a.example.com"), "unknown until the walk");
        runQueued();
        assertEquals(List.of("[a.example.com, b.example.com]"), walks);
        assertEquals(2, findings.count("a.example.com"));
        assertEquals(0, findings.count("b.example.com"));
        assertEquals(-1, findings.count("www.example.org"));
        assertEquals(1, changes);
    }

    @Test
    void theRadarsOwnIssuesAndLowSeveritiesAreNotCounted() {
        burp = List.of(issue("Hirdman Radar: Host found in infostealer logs", "https://a.example.com/", AuditIssueSeverity.HIGH),
                issue("Info", "https://a.example.com/", AuditIssueSeverity.INFORMATION),
                issue("Fp", "https://a.example.com/", AuditIssueSeverity.FALSE_POSITIVE),
                issue("Low", "https://a.example.com/", AuditIssueSeverity.LOW));
        findings.shown("example.com");
        runQueued();
        assertEquals(0, findings.count("a.example.com"));
    }

    @Test
    void aReReportedIssueIsCountedOnce() {
        burp = List.of(issue("XSS", "https://a.example.com/", AuditIssueSeverity.MEDIUM));
        findings.shown("example.com");
        runQueued();
        findings.handle(issue("XSS", "https://a.example.com/", AuditIssueSeverity.MEDIUM));
        assertEquals(1, findings.count("a.example.com"));
        findings.handle(issue("XSS", "https://a.example.com/login", AuditIssueSeverity.MEDIUM));
        assertEquals(2, findings.count("a.example.com"), "another place is another issue");
    }

    @Test
    void theHandlerCountsNewIssuesOfKnownHostsOnly() {
        findings.handle(issue("XSS", "https://a.example.com/", AuditIssueSeverity.HIGH));
        findings.handle(issue("XSS", "https://other.example.net/", AuditIssueSeverity.HIGH));
        findings.handle(issue("Hirdman Radar: Login page on a host with leaked records", "https://a.example.com/",
                AuditIssueSeverity.MEDIUM));
        findings.handle(issue("Low thing", "https://a.example.com/", AuditIssueSeverity.LOW));
        assertEquals(1, findings.count("a.example.com"));
        assertEquals(-1, findings.count("other.example.net"));
        assertEquals(1, changes);
        findings.handle(issue("XSS", "https://a.example.com/", AuditIssueSeverity.HIGH));
        assertEquals(1, changes, "nothing new, nothing to redraw");
    }

    @Test
    void theHostOfAnIssueIsReadFromItsBaseUrlWithoutThePort() {
        findings.handle(issue("XSS", "https://A.example.com:8443/app", AuditIssueSeverity.HIGH));
        assertEquals(1, findings.count("a.example.com"));
    }

    @Test
    void aDomainIsQueuedOnceAndWalkedAgainOnlyForNewHosts() {
        findings.shown("example.com");
        findings.shown("example.com");
        assertEquals(1, queued.size());
        runQueued();
        findings.shown("example.com");
        runQueued();
        assertEquals(1, walks.size(), "every host is loaded: no second walk");
        domains.put("example.com", List.of("a.example.com", "b.example.com", "c.example.com"));
        known.add("c.example.com");
        findings.shown("example.com");
        assertEquals(BurpFindings.REWALK_DELAY, delays.get(delays.size() - 1));
        runQueued();
        assertEquals(List.of("[a.example.com, b.example.com]", "[c.example.com]"), walks);
    }

    @Test
    void oneWalkPerDomainNeverPerHost() {
        findings.shown("example.com");
        runQueued();
        findings.shown("example.org");
        runQueued();
        assertEquals(2, walks.size());
    }

    @Test
    void memoryStaysBounded() {
        for (int i = 0; i < BurpFindings.MAX_PER_HOST + 50; i++) {
            findings.handle(issue("XSS " + i, "https://a.example.com/", AuditIssueSeverity.HIGH));
        }
        assertEquals(BurpFindings.MAX_PER_HOST, findings.count("a.example.com"));
    }

    @Test
    void afterCloseNothingIsWalkedOrCounted() {
        findings.shown("example.com");
        findings.close();
        runQueued();
        findings.handle(issue("XSS", "https://a.example.com/", AuditIssueSeverity.HIGH));
        findings.shown("example.org");
        assertEquals(List.of(), walks);
        assertEquals(-1, findings.count("a.example.com"));
        assertTrue(queued.isEmpty());
    }

    @Test
    void anIssueThatCannotBeReadIsLoggedOnceAndNeverThrown() {
        AuditIssue broken = fake(AuditIssue.class, (m, a) -> {
            throw new IllegalStateException("broken");
        });
        findings.handle(broken);
        findings.handle(broken);
        assertEquals(List.of("Hirdman Radar: Burp issues count skipped an issue"), errors);
    }

    @Test
    void theFirstReadMatchesHostsWhateverTheSchemeAndPort() {
        burp.api.montoya.sitemap.SiteMap map = fake(burp.api.montoya.sitemap.SiteMap.class, (m, a) -> {
            burp.api.montoya.sitemap.SiteMapFilter f = (burp.api.montoya.sitemap.SiteMapFilter) a[0];
            List<String> kept = new ArrayList<>();
            for (String url : List.of("https://a.example.com/", "http://A.example.com/x", "https://a.example.com:8443/y",
                    "https://aa.example.com/", "not a url")) {
                if (f.matches(fake(burp.api.montoya.sitemap.SiteMapNode.class, Map.of("url", url)))) {
                    kept.add(url);
                }
            }
            assertEquals(List.of("https://a.example.com/", "http://A.example.com/x", "https://a.example.com:8443/y"), kept);
            return List.of(issue("XSS", "http://a.example.com/x", AuditIssueSeverity.HIGH),
                    issue("CSRF", "https://a.example.com:8443/y", AuditIssueSeverity.MEDIUM));
        });
        BurpFindings f = new BurpFindings(hosts -> BurpFindings.existing(
                fake(burp.api.montoya.MontoyaApi.class, Map.of("siteMap", map)), hosts), d -> List.of("a.example.com"),
                known::contains, (task, delay) -> task.run(), () -> changes++, (m, e) -> errors.add(m));
        f.shown("example.com");
        assertEquals(2, f.count("a.example.com"));
        // The live handler counts the same keys, so a re-report is not counted again.
        f.handle(issue("XSS", "http://a.example.com/x", AuditIssueSeverity.HIGH));
        assertEquals(2, f.count("a.example.com"));
    }

    @Test
    void aDomainTheUserHasLeftIsNotRead() {
        findings.shown("example.com");
        findings.shown("example.org");
        runQueued();
        assertEquals(List.of("[www.example.org]"), walks);
        findings.shown("example.com");
        runQueued();
        assertEquals(2, walks.size());
    }

    @Test
    void aSkippedDomainIsReadAfterTheShortDelayWhenItComesBack() {
        findings.shown("example.com");
        findings.shown("example.org");
        runQueued();
        delays.clear();
        findings.shown("example.com");
        assertEquals(List.of(BurpFindings.SHOW_DELAY), delays, "it was never read, so no long wait");
    }
}
