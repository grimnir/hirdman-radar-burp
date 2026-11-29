package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.LoginPage.Kind;

class AttackOrderTest {

    static HostResult host(int stealer, int work, int personal, LoginPage login, Integer priority) {
        return new HostResult("h.example.com", "example.com", HostStatus.CHECKED, stealer, work, personal, 0, List.of(),
                Instant.EPOCH).withLogin(login).withPriority(priority);
    }

    static LoginPage page(Kind kind) {
        return new LoginPage(kind, "Label", "/");
    }

    @Test
    void eachSignalAddsItsPoints() {
        assertEquals(0, AttackOrder.points(host(0, 0, 0, null, null), false));
        assertEquals(3, AttackOrder.points(host(0, 0, 0, new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/"), null), false));
        assertEquals(3, AttackOrder.points(host(0, 0, 0, page(Kind.FEDERATED), null), false));
        assertEquals(2, AttackOrder.points(host(0, 0, 0, page(Kind.HTTP_AUTH), null), false));
        assertEquals(1, AttackOrder.points(host(0, 0, 0, page(Kind.PASSWORD_FORM), null), false));
        assertEquals(3, AttackOrder.points(host(1, 0, 0, null, null), false));
        assertEquals(2, AttackOrder.points(host(0, 1, 0, null, null), false));
        assertEquals(1, AttackOrder.points(host(0, 0, 1, null, null), false));
        assertEquals(1, AttackOrder.points(host(0, 0, 0, null, null), true));
    }

    @Test
    void remoteAccessAndSignOnProductsScoreThreeAndOtherProductsTwo() {
        for (String label : new String[] {"AD FS sign-in", "Outlook on the web", "Exchange admin center", "FortiGate SSL VPN",
                "Cisco AnyConnect VPN", "Ivanti Connect Secure VPN", "Palo Alto GlobalProtect VPN", "Citrix Gateway",
                "F5 BIG-IP APM", "Keycloak sign-in", "Remote Desktop Web Access", "CAS sign-in", "SonicWall SSL VPN", "Sophos",
                "Check Point", "VMware Horizon"}) {
            assertEquals(3, AttackOrder.points(host(0, 0, 0, new LoginPage(Kind.KNOWN_PATH, label, "/"), null), false), label);
        }
        for (String label : new String[] {"WordPress login", "GitLab", "Jira", "Confluence", "Jenkins", "Zimbra"}) {
            assertEquals(2, AttackOrder.points(host(0, 0, 0, new LoginPage(Kind.KNOWN_PATH, label, "/"), null), false), label);
        }
        // A label the table does not know is an other product.
        assertEquals(2, AttackOrder.points(host(0, 0, 0, page(Kind.KNOWN_PATH), null), false));
        for (String label : new String[] {"Microsoft Entra ID sign-in", "Okta sign-in", "Google sign-in"}) {
            assertEquals(3, AttackOrder.points(host(0, 0, 0, new LoginPage(Kind.FEDERATED, label, "/"), null), false), label);
        }
    }

    @Test
    void onlyTheTopServerPriorityCounts() {
        assertEquals(2, AttackOrder.points(host(0, 0, 0, null, 3), false));
        assertEquals(0, AttackOrder.points(host(0, 0, 0, null, 2), false));
        assertEquals(0, AttackOrder.points(host(0, 0, 0, null, 0), false));
    }

    @Test
    void theBestPossibleHostScoresTwelve() {
        assertEquals(12, AttackOrder.points(host(5, 5, 5, new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/"), 3), true));
    }

    @Test
    void bandsHaveTheirEdges() {
        assertEquals("P4", AttackOrder.band(0));
        assertEquals("P3", AttackOrder.band(1));
        assertEquals("P3", AttackOrder.band(3));
        assertEquals("P2", AttackOrder.band(4));
        assertEquals("P2", AttackOrder.band(6));
        assertEquals("P1", AttackOrder.band(7));
        assertEquals("P1", AttackOrder.band(12));
    }

    @Test
    void reasonsNameWhatScored() {
        HostResult h = host(12, 0, 0, new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"), 3);
        assertEquals("login page seen: FortiGate SSL VPN, 12 infostealer records, remote access host", AttackOrder.reasons(h, false));
        assertEquals("1 infostealer record, 2 work email records, 3 host login records, breach in the last 12 months",
                AttackOrder.reasons(host(1, 2, 3, null, null), true));
        assertEquals("", AttackOrder.reasons(host(0, 0, 0, null, 1), false));
        assertEquals("HTTP auth seen: HTTP Basic sign-in", AttackOrder.reasons(host(0, 0, 0,
                new LoginPage(Kind.HTTP_AUTH, "HTTP Basic sign-in", "/"), null), false));
        assertEquals("password form seen", AttackOrder.reasons(host(0, 0, 0, page(Kind.PASSWORD_FORM), null), false));
    }

    @Test
    void breachDatesCountToTheLastDayTheyMayMean() {
        assertEquals(LocalDate.of(2025, 12, 31).toEpochDay(), AttackOrder.breachDay("2025"));
        assertEquals(LocalDate.of(2024, 2, 29).toEpochDay(), AttackOrder.breachDay("2024-02"));
        assertEquals(LocalDate.of(2024, 3, 21).toEpochDay(), AttackOrder.breachDay("2024-03-21"));
        for (String bad : new String[] {null, "", "x", "2024-13", "2024-02-30", "24-01", "2024/01", "2024-1", "20240321", " 2024"}) {
            assertEquals(AttackOrder.UNKNOWN, AttackOrder.breachDay(bad), String.valueOf(bad));
        }
    }

    @Test
    void recentMeansNotOlderThanTheCutoffMonths() {
        LocalDate today = LocalDate.of(2026, 11, 28);
        long cutoff = AttackOrder.cutoffDay(today, 12);
        assertEquals(LocalDate.of(2025, 11, 28).toEpochDay(), cutoff);
        assertTrue(AttackOrder.recent(AttackOrder.breachDay("2025-11-28"), cutoff));
        assertFalse(AttackOrder.recent(AttackOrder.breachDay("2025-11-27"), cutoff));
        // A month or a year date may mean its last day.
        assertTrue(AttackOrder.recent(AttackOrder.breachDay("2025-11"), cutoff));
        assertTrue(AttackOrder.recent(AttackOrder.breachDay("2025"), cutoff));
        assertFalse(AttackOrder.recent(AttackOrder.breachDay("2024"), cutoff));
        assertFalse(AttackOrder.recent(AttackOrder.UNKNOWN, cutoff));
        assertTrue(AttackOrder.recent(AttackOrder.breachDay("2027-01-01"), cutoff));
    }
}
