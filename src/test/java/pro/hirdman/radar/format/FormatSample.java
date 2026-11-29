package pro.hirdman.radar.format;

import java.time.Instant;
import java.util.List;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.export.ResultsExport;
import pro.hirdman.radar.model.DomainCard;
import pro.hirdman.radar.model.DomainHistory;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostResult.Previous;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.ResultsJson;
import pro.hirdman.radar.model.Triage;

/**
 * The one synthetic sample every golden file is made from: every status, a login page, a domain root, previous counts, findings that share
 * texts and breach sources. Only example.com hosts. Time, version and scope are pinned here, so the output is the same on
 * every run and across version bumps.
 */
final class FormatSample {

    static final String DOMAIN = "example.com";
    static final String VERSION = "0.0.0-golden";
    static final String SITE = "https://scan.example.com";
    static final Instant NOW = Instant.parse("2026-11-20T12:00:00Z");
    static final Instant CHECKED = Instant.parse("2026-11-18T09:30:00Z");
    static final Instant EARLIER = Instant.parse("2026-11-10T08:00:00Z");

    private static final String BACKGROUND = "<p>Infostealer logs hold sign-ins of this host.</p>";
    private static final String REMEDIATION = "<p>Reset the passwords and end the sessions.</p>";

    private FormatSample() {
    }

    static Finding finding(String kind, String name, String severity, String detail) {
        return new Finding(kind, severity, "firm", name, detail, BACKGROUND, REMEDIATION, "Review the sign-ins first.");
    }

    static List<HostResult> rows() {
        HostResult leaks = new HostResult("vpn.example.com", DOMAIN, HostStatus.CHECKED, 12, 3, 1, 40,
                List.of(finding("stealer", "Infostealer records linked to host", "high", "<p>Found <b>12</b> records.</p>"),
                        finding("work", "Work accounts found in breaches", "high", "<p>Found <b>3</b> accounts.</p>")),
                CHECKED, List.of(new BreachSource("Stealer Logs", "2024-03", 12), new BreachSource("Collection One", null, 3),
                        new BreachSource("Forum Dump", "2019", 1)),
                new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"), true,
                new Previous(10, 3, 2, 35, EARLIER)).withPriority(3)
                .withTriage(new Triage(Triage.Status.IN_PROGRESS, "Asked the client for the VPN logs.\nSecond line."));
        HostResult clean = new HostResult("www.example.com", DOMAIN, HostStatus.CLEAN, 0, 0, 0, 0, List.of(), CHECKED,
                List.of(), new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/login"), false,
                new Previous(0, 0, 0, 0, EARLIER)).withPriority(0);
        HostResult first = new HostResult("mail.example.com", DOMAIN, HostStatus.CHECKED, 0, 0, 4, 9,
                List.of(finding("host", "Credentials for host found in breaches", "medium", "<p>Found <b>4</b> logins.</p>")),
                CHECKED, List.of(new BreachSource("Stealer Logs", "2023-11-02", 4)),
                new LoginPage(LoginPage.Kind.FEDERATED, "Okta sign-in", "/portal/"), false, Previous.FIRST).withPriority(3)
                .withTriage(new Triage(Triage.Status.IGNORED, ""));
        HostResult failed = new HostResult("old.example.com", DOMAIN, HostStatus.NOT_CHECKED, 0, 0, 0, 0, List.of(), CHECKED,
                List.of(), null, false, new Previous(1, 0, 0, 2, EARLIER));
        HostResult found = new HostResult("new.example.com", DOMAIN, HostStatus.FOUND, 0, 0, 0, 0, List.of(), null)
                .withPriority(2);
        // The root of a domain scan: its DB records count the domain and all its subdomains.
        HostResult root = new HostResult(DOMAIN, DOMAIN, HostStatus.CHECKED, 0, 0, 0, 11850,
                List.of(finding("breached_db_records", "Breached database records mention host", "low", "<p>Found <b>11850</b> records.</p>")),
                CHECKED, List.of(), null, false, new Previous(0, 0, 0, 11000, EARLIER, true), true);
        return List.of(leaks, clean, first, failed, found, root);
    }

    /** The rows 0.2 could hold: what project-0.2.json has, without what only 0.3 saves. */
    static List<HostResult> rowsOf02() {
        return rows().stream().filter(r -> !r.host().equals(DOMAIN)).map(r -> r.withPriority(null).withTriage(Triage.NONE))
                // A federated sign-in is new in 0.3; the 0.2 file knows no such row.
                .map(r -> r.login() != null && r.login().kind() == LoginPage.Kind.FEDERATED ? r.withLogin(null) : r).toList();
    }

    static boolean inScope(String host) {
        return host.startsWith("vpn.") || host.startsWith("www.");
    }

    /** What a domain scan said about the domain as a whole. */
    static final DomainCard CARD = new DomainCard(120L, 45L, "high", 612, 400);

    /** The totals after three finished checks of the domain. */
    static final DomainHistory HISTORY = DomainHistory.EMPTY
            .with(new DomainHistory.Entry(Instant.parse("2026-08-04T09:00:00Z"), 4, 1, 0, 4, 0, 1, 20))
            .with(new DomainHistory.Entry(Instant.parse("2026-09-15T09:00:00Z"), 5, 2, 1, 9, 2, 1, 30))
            .with(new DomainHistory.Entry(CHECKED, 5, 3, 2, 12, 3, 5, 11850));

    static String project() {
        return ResultsJson.write(rows(), CARD, HISTORY) + "\n";
    }

    static String json() {
        return ResultsExport.json(DOMAIN, rows(), FormatSample::inScope, SITE, VERSION, NOW, CARD);
    }

    static String csv() {
        return ResultsExport.csv(rows(), FormatSample::inScope, NOW);
    }
}
