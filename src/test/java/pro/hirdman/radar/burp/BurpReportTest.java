package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import burp.api.montoya.scanner.audit.issues.AuditIssue;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class BurpReportTest {

    static AuditIssue issue(String name, String baseUrl) {
        return Fakes.fake(AuditIssue.class, Map.of("name", name, "baseUrl", baseUrl));
    }

    final List<Set<String>> roots = new ArrayList<>();
    final List<List<AuditIssue>> written = new ArrayList<>();
    final List<Path> paths = new ArrayList<>();
    final List<AuditIssue> inBurp = new ArrayList<>();
    final BurpReport report = new BurpReport(r -> {
        roots.add(r);
        return inBurp;
    }, (issues, path) -> {
        written.add(issues);
        paths.add(path);
    });

    @Test
    void onlyTheRadarIssuesOfTheGivenHostsGoInTheReport() throws Exception {
        AuditIssue a = issue("Hirdman Radar: Credentials for host found in breaches", "https://vpn.example.com/");
        AuditIssue b = issue("Hirdman Radar: Login page on a host with leaked records", "https://VPN.example.com/");
        AuditIssue foreign = issue("Cross-site scripting", "https://vpn.example.com/");
        AuditIssue otherHost = issue("Hirdman Radar: Credentials for host found in breaches", "https://www.other.org/");
        AuditIssue port = issue("Hirdman Radar: Credentials for host found in breaches", "https://vpn.example.com:8443/");
        inBurp.addAll(List.of(a, foreign, otherHost, b, port));
        int n = report.write(List.of("vpn.example.com", "www.example.com"), Path.of("/opt/burp/r.html"));
        assertEquals(2, n);
        assertEquals(List.of(List.of(a, b)), written);
        assertEquals(List.of(Path.of("/opt/burp/r.html")), paths);
        assertEquals(List.of(Set.of("https://vpn.example.com/", "https://www.example.com/")), roots);
    }

    @Test
    void anHttpIssueAndALookAlikeHostAreLeftOut() throws Exception {
        inBurp.add(issue("Hirdman Radar: Credentials for host found in breaches", "http://vpn.example.com/"));
        inBurp.add(issue("Hirdman Radar: Credentials for host found in breaches", "https://vpn.example.com.evil.org/"));
        assertEquals(0, report.write(List.of("vpn.example.com"), Path.of("/opt/burp/r.html")));
        assertEquals(List.of(), written);
    }

    @Test
    void withoutIssuesNothingIsWritten() throws Exception {
        inBurp.add(issue("Cross-site scripting", "https://vpn.example.com/"));
        assertEquals(0, report.write(List.of("vpn.example.com"), Path.of("/opt/burp/r.html")));
        assertEquals(List.of(), written);
        assertEquals(0, report.write(List.of(), Path.of("/opt/burp/r.html")));
        assertTrue(roots.size() <= 1);
    }
}
