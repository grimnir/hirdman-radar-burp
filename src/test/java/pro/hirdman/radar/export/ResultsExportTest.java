package pro.hirdman.radar.export;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;

class ResultsExportTest {

    static final Instant AT = Instant.parse("2026-11-17T20:00:00Z");

    static Finding f(String name, String severity) {
        return new Finding("kind-" + name, severity, "firm", name, "<p>Found <b>3</b> records.</p>", "<p>Why.</p>", "<p>Fix.</p>");
    }

    final HostResult leaky = new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, 12, 3, 1, 40,
            List.of(f("Infostealer records linked to host", "high"), f("Work accounts found in breaches", "high")), AT,
            List.of(new BreachSource("Stealer Logs", "2024-03", 12), new BreachSource("Collection #1", null, 3)));
    final HostResult unknown = new HostResult("old.example.com", "example.com", HostStatus.NOT_CHECKED, 0, 0, 0, 0, List.of(), AT);
    final HostResult found = new HostResult("new.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null);
    final List<HostResult> rows = List.of(leaky, unknown, found);

    @Test
    void jsonCarriesTheTriageStatusAndNoteAndTheCsvDoesNot() {
        HostResult marked = leaky.withTriage(new pro.hirdman.radar.model.Triage(pro.hirdman.radar.model.Triage.Status.REPORTED,
                "Sent in the weekly report."));
        String json = ResultsExport.json("example.com", List.of(marked, unknown), h -> true, null, "0.3.0", AT);
        JsonArray hosts = JsonParser.parseString(json).getAsJsonObject().getAsJsonArray("hosts");
        assertEquals("reported", hosts.get(0).getAsJsonObject().get("triage").getAsString());
        assertEquals("Sent in the weekly report.", hosts.get(0).getAsJsonObject().get("note").getAsString());
        assertEquals("new", hosts.get(1).getAsJsonObject().get("triage").getAsString());
        assertTrue(hosts.get(1).getAsJsonObject().get("note").isJsonNull());
        assertFalse(ResultsExport.csv(List.of(marked), h -> true, AT).contains("Sent in the weekly report."));
        assertEquals(ResultsExport.csv(List.of(leaky), h -> true, AT).lines().findFirst().orElseThrow(),
                ResultsExport.csv(List.of(marked), h -> true, AT).lines().findFirst().orElseThrow());
    }

    @Test
    void jsonHasCountsAndFindingNamesOnly() {
        String json = ResultsExport.json("example.com", rows, h -> h.startsWith("vpn."), "https://scan.hirdman.pro", "0.1.0",
                Instant.parse("2026-11-17T21:00:00Z"));
        JsonObject root = JsonParser.parseString(json).getAsJsonObject();
        assertEquals("Hirdman Radar", root.get("tool").getAsString());
        assertEquals(2, root.get("schema").getAsInt());
        assertEquals("0.1.0", root.get("version").getAsString());
        assertEquals("2026-11-17T21:00:00Z", root.get("exported_at").getAsString());
        assertEquals("example.com", root.get("domain").getAsString());
        assertEquals("https://scan.hirdman.pro/?domain=example.com", root.get("report_url").getAsString());
        assertEquals("Counts only: no accounts, passwords, raw records or dumps.", root.get("note").getAsString());
        assertEquals(3, root.getAsJsonArray("hosts").size());

        JsonObject h = root.getAsJsonArray("hosts").get(0).getAsJsonObject();
        assertEquals("vpn.example.com", h.get("host").getAsString());
        assertEquals("leaks", h.get("status").getAsString());
        assertEquals("high", h.get("risk").getAsString());
        assertTrue(h.get("in_scope").getAsBoolean());
        assertEquals(12, h.get("stealer").getAsInt());
        assertEquals(3, h.get("work_accounts").getAsInt());
        assertEquals(1, h.get("personal_accounts").getAsInt());
        assertEquals(40, h.get("db_records").getAsLong());
        assertEquals("2026-11-17T20:00:00Z", h.get("checked_at").getAsString());
        JsonObject finding = h.getAsJsonArray("findings").get(0).getAsJsonObject();
        assertEquals("Infostealer records linked to host", finding.get("name").getAsString());
        assertEquals("high", finding.get("severity").getAsString());
        assertEquals("firm", finding.get("confidence").getAsString());
        assertEquals("kind-Infostealer records linked to host", finding.get("kind").getAsString());
        assertEquals(4, finding.size(), "server texts stay out: " + finding);
        assertEquals("2024-03", h.get("latest_breach").getAsString());
        JsonObject source = h.getAsJsonArray("breach_sources").get(1).getAsJsonObject();
        assertEquals("Collection #1", source.get("name").getAsString());
        assertTrue(source.get("date").isJsonNull());
        assertEquals(3, source.get("count").getAsInt());

        JsonObject n = root.getAsJsonArray("hosts").get(1).getAsJsonObject();
        assertEquals("failed", n.get("status").getAsString());
        assertFalse(n.get("in_scope").getAsBoolean());
        assertTrue(n.get("stealer").isJsonNull(), "unknown counts are null, never 0");
        assertTrue(n.get("latest_breach").isJsonNull());
        assertTrue(n.get("breach_sources").isJsonNull());
        assertTrue(root.getAsJsonArray("hosts").get(2).getAsJsonObject().get("checked_at").isJsonNull());
    }

    @Test
    void theLoginPageSeenInTrafficIsExported() {
        HostResult r = rows.get(0).withLogin(new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"));
        JsonArray hosts = JsonParser.parseString(ResultsExport.json("example.com", List.of(r, rows.get(1)), h -> true, null, "0.1.0",
                AT)).getAsJsonObject().getAsJsonArray("hosts");
        JsonObject login = hosts.get(0).getAsJsonObject().getAsJsonObject("login_page");
        assertEquals("fortigate_vpn", login.get("type").getAsString());
        assertEquals("/remote/login", login.get("path").getAsString());
        assertTrue(hosts.get(1).getAsJsonObject().get("login_page").isJsonNull());
        assertTrue(ResultsExport.csv(List.of(r), h -> true, AT).strip().endsWith(",FortiGate SSL VPN at /remote/login,,,new,P1,fortigate_vpn"),
                ResultsExport.csv(List.of(r), h -> true, AT));
    }

    @Test
    void jsonWithoutASiteHasNoReportUrl() {
        JsonObject root = JsonParser.parseString(ResultsExport.json("example.com", List.of(), h -> false, null, "0.1.0", AT))
                .getAsJsonObject();
        assertTrue(root.get("report_url").isJsonNull());
    }

    @Test
    void csvHasOneLinePerHost() {
        assertEquals("""
                host,domain,status,risk,scope,stealer,work_accounts,personal_accounts,db_records,latest_breach,checked_at,breach_sources,\
                findings,login_page,change,type,triage,start_here,login_kind
                vpn.example.com,example.com,Checked (leaks found),High,in,12,3,1,40,2024-03,2026-11-17T20:00:00Z,Stealer Logs: 12 (2024-03); \
                Collection #1: 3,Infostealer records linked to host (high); Work accounts found in breaches (high),,,,new,P2,
                old.example.com,example.com,Check failed,,out,,,,,,2026-11-17T20:00:00Z,,,,,,new,P4,
                new.example.com,example.com,Not checked yet,,out,,,,,,,,,,,,new,P4,
                """, ResultsExport.csv(rows, h -> h.startsWith("vpn."), AT));
    }

    @Test
    void csvEndsWithTypeTriageStartHereAndLoginKind() {
        HostResult remote = leaky.withLogin(new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"))
                .withTriage(new pro.hirdman.radar.model.Triage(pro.hirdman.radar.model.Triage.Status.REPORTED, "=note")).withPriority(3);
        String[] head = ResultsExport.csv(List.of(remote), h -> false, AT).lines().findFirst().orElseThrow().split(",");
        assertEquals(List.of("type", "triage", "start_here", "login_kind"), List.of(head).subList(head.length - 4, head.length));
        String line = ResultsExport.csv(List.of(remote), h -> false, AT).lines().toList().get(1);
        assertTrue(line.endsWith(",3,reported,P1,fortigate_vpn"), line);
        assertFalse(line.contains("=note"), line);
        // A breach inside the last 12 months before the export makes 3 (Infostealer) + 1 = 4 points, P2.
        HostResult recent = new HostResult("b.example.com", "example.com", HostStatus.CHECKED, 1, 0, 0, 0, List.of(), AT,
                List.of(new BreachSource("Stealer Logs", "2026-05", 1)));
        assertTrue(ResultsExport.csv(List.of(recent), h -> false, AT).strip().endsWith(",,,new,P2,"));
    }

    @Test
    void csvQuotesCellsAndDefusesFormulas() {
        HostResult odd = new HostResult("a.example.com", "example.com", HostStatus.CHECKED, 1, 0, 0, 0,
                List.of(f("=HYPERLINK(\"http://x\",\"y\")", "low")), AT);
        String line = ResultsExport.csv(List.of(odd), h -> false, AT).lines().toList().get(1);
        assertTrue(line.endsWith(",\"'=HYPERLINK(\"\"http://x\"\",\"\"y\"\") (low)\",,,,new,P3,"), line);
        assertEquals("", ResultsExport.cell(""));
        assertEquals("'+1", ResultsExport.cell("+1"));
        assertEquals("'-1", ResultsExport.cell("-1"));
        assertEquals("'@a", ResultsExport.cell("@a"));
        assertEquals("\"a,b\"", ResultsExport.cell("a,b"));
        assertEquals("\"a\nb\"", ResultsExport.cell("a\nb"));
        assertEquals("\"a\rb\"", ResultsExport.cell("a\rb"));
        assertEquals("\"say \"\"hi\"\"\"", ResultsExport.cell("say \"hi\""));
    }

    @Test
    void fileNameNamesTheDomain() {
        assertEquals("hirdman-radar-example.com.json", ResultsExport.fileName("example.com", "json"));
        assertEquals("hirdman-radar-results.csv", ResultsExport.fileName(null, "csv"));
    }

    @Test
    void theChangeSinceThePreviousCheckIsExported() {
        HostResult again = leaky.withPrevious(new HostResult.Previous(2, 3, 1, 41, AT.minusSeconds(3600)));
        HostResult first = leaky.withPrevious(HostResult.Previous.FIRST);
        String csv = ResultsExport.csv(List.of(again, first, unknown), h -> true, AT);
        List<String> lines = csv.lines().toList();
        assertTrue(lines.get(1).contains(",\"Infostealer +10, DB records -1\","), lines.get(1));
        assertTrue(lines.get(2).contains(",new,,new,"), lines.get(2));
        assertTrue(lines.get(3).contains(",,,,,new,P4,"), lines.get(3));

        JsonArray hosts = JsonParser.parseString(ResultsExport.json("example.com", List.of(again, first, unknown), h -> true, null,
                "0.1.0", AT)).getAsJsonObject().getAsJsonArray("hosts");
        JsonObject p = hosts.get(0).getAsJsonObject().getAsJsonObject("previous");
        assertEquals(2, p.get("stealer").getAsInt());
        assertEquals(3, p.get("work_accounts").getAsInt());
        assertEquals(1, p.get("personal_accounts").getAsInt());
        assertEquals(41, p.get("db_records").getAsLong());
        assertEquals("2026-11-17T19:00:00Z", p.get("checked_at").getAsString());
        assertTrue(hosts.get(1).getAsJsonObject().getAsJsonObject("previous").get("checked_at").isJsonNull());
        assertTrue(hosts.get(2).getAsJsonObject().get("previous").isJsonNull());
    }

    @Test
    void jsonLinesHasOneFlatObjectPerHostWithTheTableFieldsOnly() {
        Instant now = Instant.parse("2026-11-20T12:00:00Z");
        HostResult marked = leaky.withTriage(new pro.hirdman.radar.model.Triage(pro.hirdman.radar.model.Triage.Status.REPORTED,
                "Secret remark"));
        String text = ResultsExport.jsonLines(List.of(marked, unknown), h -> h.startsWith("vpn."), "0.3.0", now);
        List<String> lines = text.lines().toList();
        assertEquals(2, lines.size());
        assertTrue(text.endsWith("}\n"), text);
        assertFalse(text.contains("Secret"), text);
        assertFalse(text.contains("triage"), text);
        JsonObject vpn = JsonParser.parseString(lines.get(0)).getAsJsonObject();
        assertEquals(java.util.Set.of("host.name", "domain", "event.created", "radar.risk", "radar.stealer", "radar.work",
                "radar.host_logins", "radar.db_records", "radar.latest_breach", "radar.checked_at", "radar.in_scope", "tool.version",
                "radar.notice"), vpn.keySet());
        assertEquals("vpn.example.com", vpn.get("host.name").getAsString());
        assertEquals("example.com", vpn.get("domain").getAsString());
        assertEquals("2026-11-20T12:00:00Z", vpn.get("event.created").getAsString());
        assertEquals("high", vpn.get("radar.risk").getAsString());
        assertEquals(12, vpn.get("radar.stealer").getAsInt());
        assertEquals(3, vpn.get("radar.work").getAsInt());
        assertEquals(1, vpn.get("radar.host_logins").getAsInt());
        assertEquals(40, vpn.get("radar.db_records").getAsLong());
        assertEquals("2024-03", vpn.get("radar.latest_breach").getAsString());
        assertEquals("2026-11-17T20:00:00Z", vpn.get("radar.checked_at").getAsString());
        assertTrue(vpn.get("radar.in_scope").getAsBoolean());
        assertEquals("0.3.0", vpn.get("tool.version").getAsString());
        assertEquals("Counts only, records not verified", vpn.get("radar.notice").getAsString());
        JsonObject old = JsonParser.parseString(lines.get(1)).getAsJsonObject();
        assertTrue(old.get("radar.stealer").isJsonNull());
        assertTrue(old.get("radar.risk").isJsonNull());
        assertFalse(old.get("radar.in_scope").getAsBoolean());
    }

    @Test
    void noRowsGiveNoJsonLines() {
        assertEquals("", ResultsExport.jsonLines(List.of(), h -> true, "0.3.0", AT));
    }
}
