package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.Meta;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.model.ResultStore;

class RestCheckTest {

    final ResultStore store = new ResultStore();

    void checked(String host, boolean ok) {
        store.apply("example.com", new Check(false, host, 0, 0, 0, 0, 0, ok, List.of()), Instant.EPOCH);
    }

    RestCheck of(int n) {
        return new RestCheck("example.com", IntStream.range(0, n).mapToObj(i -> "h" + i + ".example.com").toList());
    }

    @Test
    void onlyForADomainThatWasCheckedAndHasFoundSubdomains() {
        store.found("example.com", List.of("a.example.com", "b.example.com"));
        assertTrue(RestCheck.of("example.com", store.domain("example.com")).isEmpty());
        checked("example.com", false);
        assertTrue(RestCheck.of("example.com", store.domain("example.com")).isEmpty());
        checked("example.com", true);
        checked("b.example.com", true);
        RestCheck r = RestCheck.of("example.com", store.domain("example.com")).orElseThrow();
        assertEquals(List.of("a.example.com"), r.hosts());
        assertEquals("1 subdomain of example.com is not checked yet.", r.line());
        checked("a.example.com", false);
        assertTrue(RestCheck.of("example.com", store.domain("example.com")).isEmpty());
        assertTrue(RestCheck.of(null, List.of()).isEmpty());
    }

    @Test
    void theQuestionSaysHowLongTheHourlyLimitMakesIt() {
        assertEquals("1100 subdomains of example.com are not checked yet.", of(1100).line());
        assertEquals("Check 1100 subdomains of example.com that are not checked yet? Your address can check 120 more hosts"
                + " this hour and 300 an hour after that, so this takes about 4 h; keep Burp open.",
                of(1100).question(new Meta.Limits(50, 1.5, 300, 120)));
        assertEquals("Check 60 subdomains of example.com that are not checked yet? Your address can check 120 more hosts"
                + " this hour.", of(60).question(new Meta.Limits(50, 1.5, 300, 120)));
        assertEquals("Check 60 subdomains of example.com that are not checked yet? Your address can check 0 more hosts"
                + " this hour and 300 an hour after that, so this takes about 1 h; keep Burp open.",
                of(60).question(new Meta.Limits(50, 1.5, 300, 0)));
        assertEquals("Check 1100 subdomains of example.com that are not checked yet?",
                of(1100).question(new Meta.Limits(400, 1.5, 0)));
        assertEquals("Check 1100 subdomains of example.com that are not checked yet?", of(1100).question(null));
        // No allowance reported, or no hourly limit: nothing to estimate.
        assertEquals("Check 1100 subdomains of example.com that are not checked yet?",
                of(1100).question(new Meta.Limits(50, 1.5, 300)));
        assertEquals("Check 1100 subdomains of example.com that are not checked yet?",
                of(1100).question(new Meta.Limits(400, 1.5, 0, 0)));
        assertEquals("Check 120 subdomains of example.com that are not checked yet? Your address can check 120 more hosts"
                + " this hour.", of(120).question(new Meta.Limits(50, 1.5, 300, 120)));
        assertEquals("Check 700 subdomains of example.com that are not checked yet? Your address can check 120 more hosts"
                + " this hour and 300 an hour after that, so this takes about 2 h; keep Burp open.",
                of(700).question(new Meta.Limits(50, 1.5, 300, 120)));
    }

    @Test
    void theMostImportantComeFirstThenHostsInScopeThenByName() {
        store.apply("example.com", new Check(false, "example.com", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        store.found("example.com", List.of("blog.example.com", "a.example.com", "vpn.example.com", "dev.example.com", "mail.example.com",
                "z.example.com", "none.example.com"),
                java.util.Map.of("blog.example.com", 0, "a.example.com", 0, "vpn.example.com", 3, "dev.example.com", 1,
                        "mail.example.com", 3, "z.example.com", 0));
        RestCheck r = RestCheck.of("example.com", store.domain("example.com"), h -> h.startsWith("z.") || h.startsWith("mail."))
                .orElseThrow();
        assertEquals(List.of("mail.example.com", "vpn.example.com", "dev.example.com", "z.example.com", "a.example.com",
                "blog.example.com", "none.example.com"), r.hosts());
        assertEquals(List.of("mail.example.com", "vpn.example.com"), r.top(2));
        assertEquals(r.hosts(), r.top(99));
        assertEquals(List.of(), r.top(-1));
    }

    @Test
    void orderedKeepsOnlyHostsNotCheckedYet() {
        store.found("example.com", List.of("a.example.com", "b.example.com"), java.util.Map.of("b.example.com", 3));
        checked("a.example.com", true);
        assertEquals(List.of("b.example.com"), RestCheck.ordered(store.domain("example.com"), h -> false));
    }

    @Test
    void theCountIsWhatTheHourAllowsAtMostMaxHosts() {
        assertEquals(50, RestCheck.important(new Meta.Limits(50, 1.5, 300, 120), 612));
        assertEquals(40, RestCheck.important(new Meta.Limits(50, 1.5, 300, 40), 612));
        assertEquals(7, RestCheck.important(new Meta.Limits(50, 1.5, 300, 120), 7));
        assertEquals(0, RestCheck.important(new Meta.Limits(50, 1.5, 300, 0), 612));
        // A key: no hourly limit and no hosts_left, so max_hosts rules.
        assertEquals(400, RestCheck.important(new Meta.Limits(400, 1.5, 0), 612));
        assertEquals(50, RestCheck.important(new Meta.Limits(50, 1.5, 300), 612));
        assertEquals(50, RestCheck.important(null, 612));
        assertEquals(3, RestCheck.important(null, 3));
    }

    @Test
    void theTextNamesTheCount() {
        assertEquals("Check the 50 most important", RestCheck.importantText(50));
        assertEquals("Check the most important", RestCheck.importantText(1));
        assertEquals("Check the most important", RestCheck.importantText(0));
    }
}
