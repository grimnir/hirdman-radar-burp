package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class HarvestScanCheckTest {

    final List<HttpResponse> read = new ArrayList<>();
    final List<String> errors = new ArrayList<>();
    final AuditResult none = fake(AuditResult.class, Map.of("auditIssues", List.of()));
    RuntimeException failure;

    HarvestScanCheck check() {
        return new HarvestScanCheck(r -> {
            if (failure != null) {
                throw failure;
            }
            read.add(r);
        }, issues -> {
            assertEquals(List.of(), issues, "the check reports no issue");
            return none;
        }, (m, e) -> errors.add(m));
    }

    static HttpRequestResponse base(HttpResponse response) {
        return fake(HttpRequestResponse.class, Map.of("hasResponse", response != null, "response",
                response == null ? Fakes.DEFAULT : response));
    }

    @Test
    void handsTheResponseToTheHarvestAndReportsNothing() {
        HttpResponse response = fake(HttpResponse.class, Map.of());
        assertSame(none, check().doCheck(base(response)));
        assertEquals(List.of(response), read);
    }

    @Test
    void anItemWithoutAResponseIsLeftAlone() {
        assertSame(none, check().doCheck(base(null)));
        assertEquals(List.of(), read);
    }

    @Test
    void aFailureIsLoggedOnceAndBurpGetsAnEmptyResult() {
        failure = new IllegalStateException("odd page");
        HarvestScanCheck c = check();
        HttpResponse response = fake(HttpResponse.class, Map.of());
        assertSame(none, c.doCheck(base(response)));
        assertSame(none, c.doCheck(base(response)));
        assertEquals(1, errors.size(), errors.toString());
    }

    @Test
    void itsNameDiffersFromTheIssuesCheck() {
        assertNotEquals(RadarScanCheck.NAME, check().checkName());
        AuditIssue a = fake(AuditIssue.class, Map.of());
        assertEquals(ConsolidationAction.KEEP_BOTH, check().consolidateIssues(a, a));
    }
}
