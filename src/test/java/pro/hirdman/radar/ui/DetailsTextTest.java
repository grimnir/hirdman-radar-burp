package pro.hirdman.radar.ui;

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

class DetailsTextTest {

    static final Instant AT = Instant.parse("2026-11-17T14:02:33Z");
    static final Instant EARLIER = Instant.parse("2026-11-10T08:00:00Z");

    static HostResult leaky() {
        Finding f = new Finding("stealer", "high", "firm", "Infostealer records linked to host",
                "<p>Found <b>12</b> records &amp; more.</p><script>alert(1)</script>",
                "<p>Background.</p>", "<p>Reset the passwords.</p><ul><li>End sessions</li></ul>", "Review the sign-ins first.");
        return new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, 12, 3, 1, 40, List.of(f), AT,
                List.of(new BreachSource("Stealer Logs", "2024-03", 12), new BreachSource("Collection One", null, 3)),
                new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"), false,
                new HostResult.Previous(10, 3, 2, 35, EARLIER))
                .withTriage(new Triage(Triage.Status.IN_PROGRESS, "Asked the client."));
    }

    @Test
    void theTextHoldsEverythingTheRowKnowsAsPlainLines() {
        String text = DetailsText.of(leaky());
        assertTrue(text.startsWith("vpn.example.com: High risk.\n"), text);
        assertTrue(text.contains("Login page seen in traffic: FortiGate SSL VPN at /remote/login."), text);
        assertTrue(text.contains("Breach sources\n"), text);
        assertTrue(text.contains("Stealer Logs") && text.contains("2024-03"), text);
        assertTrue(text.contains("Collection One") && text.contains("no date"), text);
        assertTrue(text.contains("Previous check 2026-11-10 08:00 UTC: Infostealer 10, Work 3, Host logins 2, DB records 35."), text);
        assertTrue(text.contains("Triage: In progress\nNote: Asked the client."), text);
        assertTrue(text.contains("Review: Review the sign-ins first."), text);
    }

    @Test
    void serverDetailAndRemediationAreShownAsPlainTextNeverAsHtml() {
        String text = DetailsText.of(leaky());
        assertTrue(text.contains("Detail: Found 12 records & more.\n\n<script>alert(1)</script>"), text);
        assertTrue(text.contains("Remediation: Reset the passwords.\n\n- End sessions"), text);
        assertFalse(text.contains("<p>"), text);
        assertFalse(text.contains("<b>"), text);
        assertFalse(text.contains("<ul>"), text);
        assertFalse(text.toLowerCase(java.util.Locale.ROOT).contains("<html"), text);
    }

    @Test
    void aFoundHostAndATriagelessHostSayLittle() {
        HostResult found = new HostResult("a.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null);
        String text = DetailsText.of(found);
        assertEquals("a.example.com was found as a subdomain of example.com and is not checked yet.\n\nTriage: New", text);
        assertFalse(text.contains("Breach sources"));
        assertFalse(text.contains("Review:"));
    }

    @Test
    void textFromTheServerIsOneLineWhereItNamesThings() {
        Finding f = new Finding("k", "high", "firm", "Name", "", "", "", null);
        HostResult r = new HostResult("a.example.com", "example.com", HostStatus.CHECKED, 1, 0, 0, 0, List.of(f), AT,
                List.of(new BreachSource("Bad\nName\tHere", "2024", 1)));
        String text = DetailsText.of(r);
        assertTrue(text.contains("Bad Name Here"), text);
        assertFalse(text.contains("Bad\nName"), text);
    }

    @Test
    void theMessageOfTheHcServiceIsNotPartOfAnyRow() {
        // The warning's text is in a ServerEvent, never in a HostResult, so no details text can carry it.
        for (var c : HostResult.class.getRecordComponents()) {
            assertFalse(c.getName().toLowerCase(java.util.Locale.ROOT).contains("message"), c.getName());
        }
    }
}
