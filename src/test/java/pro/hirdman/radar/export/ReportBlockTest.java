package pro.hirdman.radar.export;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.Triage;

class ReportBlockTest {

    static final Instant AT = Instant.parse("2026-11-18T09:30:00Z");

    static Finding f(String name, String severity) {
        return new Finding("kind-" + name, severity, "firm", name, "<p>Found <b>3</b> records.</p>", "<p>Why.</p>", "<p>Fix.</p>");
    }

    final HostResult vpn = new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, 12, 3, 1, 40,
            List.of(f("Infostealer records linked to host", "high"), f("Host logins", "medium")), AT,
            List.of(new BreachSource("Stealer Logs", "2024-03", 12), new BreachSource("Collection One", null, 3)),
            new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"), false);

    @Test
    void oneHostIsOneMarkdownBlockWithTheCountsSourcesLoginPageAndDate() {
        assertEquals("""
                ### vpn.example.com

                - Risk: High
                - Infostealer: 12. Work: 3. Host logins: 1. DB records: 40.
                - Latest known breach: 2024-03
                - Findings: High: Infostealer records linked to host; Medium: Host logins
                - Breach sources: Stealer Logs (2024-03): 12; Collection One: 3
                - Login page seen in traffic: FortiGate SSL VPN at /remote/login
                - Checked 2026-11-18 09:30 UTC
                - Counts only, records not verified
                - Latest scan of example.com and its subdomains: https://scan.hirdman.pro/?domain=example.com
                """, ReportBlock.of(vpn, "https://scan.hirdman.pro"));
    }

    @Test
    void aSavedResultIsMarkedAndNoSiteGivesNoLink() {
        String text = ReportBlock.of(vpn.withLogin(null).withPrevious(null), null);
        assertFalse(text.contains("Login page"), text);
        assertFalse(text.contains("scan"), text);
        HostResult saved = new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, 1, 0, 0, 0, List.of(), AT, List.of(),
                null, true);
        assertTrue(ReportBlock.of(saved, null).contains("- Checked 2026-11-18 09:30 UTC (saved result)\n"));
    }

    @Test
    void theTriageNoteAndStatusNeverGoIn() {
        HostResult marked = vpn.withTriage(new Triage(Triage.Status.REPORTED, "Secret client remark"));
        String text = ReportBlock.of(marked, null);
        assertFalse(text.contains("Secret"), text);
        assertFalse(text.toLowerCase(java.util.Locale.ROOT).contains("reported"), text);
        assertEquals(ReportBlock.of(vpn, null), text);
    }

    @Test
    void thereIsNoHtmlAndServerTextCannotMakeMarkdownOrTags() {
        HostResult odd = new HostResult("a.example.com", "example.com", HostStatus.CHECKED, 1, 0, 0, 0,
                List.of(f("<b>Bold</b> [x](http://evil.example.net) *it*", "low")), AT,
                List.of(new BreachSource("<img src=x> _a_ | b", null, 1)));
        String text = ReportBlock.of(odd, null);
        assertFalse(text.matches("(?s).*(?<!\\\\)<.*"), text);
        assertFalse(text.contains("[x]("), text);
        assertTrue(text.contains("\\<b\\>Bold"), text);
    }

    @Test
    void hostsThatWereNotCheckedSaySoInsteadOfCounts() {
        HostResult found = new HostResult("new.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null);
        assertEquals("### new.example.com\n\n- Not checked yet\n- Counts only, records not verified\n", ReportBlock.of(found, null));
        HostResult failed = new HostResult("old.example.com", "example.com", HostStatus.NOT_CHECKED, 0, 0, 0, 0, List.of(), AT);
        assertTrue(ReportBlock.of(failed, null).contains("- Could not be checked, last tried 2026-11-18 09:30 UTC\n"));
    }

    @Test
    void severalHostsAreSeparatedByABlankLine() {
        String text = ReportBlock.of(List.of(vpn, vpn), null);
        assertEquals(2, text.split("### vpn", -1).length - 1);
        assertTrue(text.contains("not verified\n\n### vpn"), text);
        assertEquals("", ReportBlock.of(List.of(), null));
    }

    @Test
    void aCleanHostSaysNoLeaksWereCounted() {
        HostResult clean = new HostResult("www.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), AT);
        String text = ReportBlock.of(clean, null);
        assertTrue(text.contains("- No leaks counted\n"), text);
        assertFalse(text.contains("Risk"), text);
    }
}
