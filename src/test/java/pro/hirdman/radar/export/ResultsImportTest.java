package pro.hirdman.radar.export;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.issues.IssueOptions;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.issues.IssueSpec;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostResult.Previous;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.Risk;

class ResultsImportTest {

    static final Instant AT = Instant.parse("2026-11-17T20:00:00Z");
    static final Instant NOW = Instant.parse("2026-11-18T09:00:00Z");

    static Finding f(String kind, String name, String severity) {
        return new Finding(kind, severity, "tentative", name, "<p>server detail</p>", "<p>Why.</p>", "<p>Fix.</p>");
    }

    final HostResult leaky = new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, 12, 3, 1, 40,
            List.of(f("stealer_logs", "Infostealer records linked to host", "high"),
                    f("work_accounts", "Work accounts found in breaches", "high")), AT,
            List.of(new BreachSource("Stealer Logs", "2024-03", 12), new BreachSource("Collection #1", null, 3)))
            .withLogin(new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"))
            .withPrevious(new Previous(2, 3, 1, 41, AT.minusSeconds(3600)));
    final HostResult clean = new HostResult("dev.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), AT)
            .withLogin(new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/login"))
            .withPrevious(Previous.FIRST);
    final HostResult failed = new HostResult("old.example.com", "example.com", HostStatus.NOT_CHECKED, 0, 0, 0, 0, List.of(), AT)
            .withLogin(new LoginPage(LoginPage.Kind.HTTP_AUTH, "NTLM sign-in", "/"))
            .withPrevious(new Previous(5, 0, 0, 0, AT.minusSeconds(60)));
    final HostResult found = new HostResult("new.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null);

    String export(List<HostResult> rows) {
        return ResultsExport.json("example.com", rows, h -> true, "https://scan.hirdman.pro", "0.2.0", NOW);
    }

    /** The export with {@code change} applied to its JSON tree. */
    String edited(Consumer<JsonObject> change) {
        JsonObject root = JsonParser.parseString(export(List.of(leaky, clean, failed, found))).getAsJsonObject();
        change.accept(root);
        return root.toString();
    }

    static JsonObject host(JsonObject root, int i) {
        return root.getAsJsonArray("hosts").get(i).getAsJsonObject();
    }

    String refusal(String json) {
        return assertThrows(ResultsImport.Refused.class, () -> ResultsImport.parse(json, NOW)).getMessage();
    }

    @Test
    void anExportComesBackAsTheSameRowsWithoutServerTexts() throws Exception {
        List<HostResult> back = ResultsImport.parse(export(List.of(leaky, clean, failed, found)), NOW).rows();
        assertEquals(4, back.size());
        HostResult v = back.get(0);
        assertEquals(List.of("vpn.example.com", "example.com", HostStatus.CHECKED), List.of(v.host(), v.domain(), v.status()));
        assertEquals(List.of(12, 3, 1), List.of(v.stealer(), v.work(), v.personal()));
        assertEquals(40, v.dbRecords());
        assertEquals(AT, v.checkedAt());
        assertEquals(leaky.sources(), v.sources());
        assertEquals(leaky.login(), v.login());
        assertEquals(leaky.previous(), v.previous());
        assertEquals(Risk.HIGH, v.risk());
        assertFalse(v.replayed());
        assertEquals(List.of(new Finding("stealer_logs", "high", "tentative", "Infostealer records linked to host", null, null, null),
                new Finding("work_accounts", "high", "tentative", "Work accounts found in breaches", null, null, null)), v.findings());
        assertEquals(clean, back.get(1));
        assertEquals(failed, back.get(2));
        assertEquals(found, back.get(3));
    }

    @Test
    void anOlderExportWithoutKindsOrPreviousCountsIsRead() throws Exception {
        String old = edited(root -> {
            for (JsonElement h : root.getAsJsonArray("hosts")) {
                h.getAsJsonObject().remove("previous");
                for (JsonElement f : h.getAsJsonObject().getAsJsonArray("findings")) {
                    f.getAsJsonObject().remove("kind");
                }
            }
        });
        HostResult v = ResultsImport.parse(old, NOW).rows().get(0);
        assertNull(v.previous());
        assertNull(v.findings().get(0).kind());
        assertEquals("Infostealer records linked to host", v.findings().get(0).name());
    }

    @Test
    void namesAreNormalizedAsEverywhereElse() throws Exception {
        String json = edited(root -> {
            host(root, 0).addProperty("host", "VPN.Example.com.");
            host(root, 0).addProperty("domain", "EXAMPLE.com");
        });
        HostResult v = ResultsImport.parse(json, NOW).rows().get(0);
        assertEquals("vpn.example.com", v.host());
        assertEquals("example.com", v.domain());
    }

    @Test
    void anythingButAnExportIsRefused() {
        assertEquals("the file is not JSON", refusal("{not json"));
        assertEquals("the file is not a Hirdman Radar JSON export", refusal("[1, 2]"));
        assertEquals("the file is not a Hirdman Radar JSON export", refusal("{\"tool\": \"Other\", \"hosts\": []}"));
        assertEquals("the file is not a Hirdman Radar JSON export", refusal("{\"hosts\": []}"));
        assertEquals("the file has no host list", refusal("{\"tool\": \"Hirdman Radar\"}"));
        assertEquals("the file is empty", refusal("  "));
    }

    @Test
    void theTriageOfAnExportIsCheckedButNeverTakenIn() throws Exception {
        String json = edited(root -> {
            host(root, 0).addProperty("triage", "done");
            host(root, 0).addProperty("note", "Looked at it.");
        });
        List<HostResult> back = ResultsImport.parse(json, NOW).rows();
        assertEquals(pro.hirdman.radar.model.Triage.NONE, back.get(0).triage());
        assertEquals("host 1 (vpn.example.com): triage is not a status",
                refusal(edited(root -> host(root, 0).addProperty("triage", "postponed"))));
        assertEquals("host 1 (vpn.example.com): note is not text",
                refusal(edited(root -> host(root, 0).addProperty("note", 5))));
    }

    @Test
    void unknownFieldsAreRefusedWithTheirPlace() {
        assertEquals("unknown field \"extra\"", refusal(edited(root -> root.addProperty("extra", 1))));
        assertEquals("host 2 (dev.example.com): unknown field \"script\"",
                refusal(edited(root -> host(root, 1).addProperty("script", "x"))));
        assertEquals("host 1 (vpn.example.com): finding 1: unknown field \"detail\"",
                refusal(edited(root -> host(root, 0).getAsJsonArray("findings").get(0).getAsJsonObject().addProperty("detail", "<b>"))));
        assertEquals("host 1 (vpn.example.com): breach_sources: unknown field \"url\"",
                refusal(edited(root -> host(root, 0).getAsJsonArray("breach_sources").get(0).getAsJsonObject().addProperty("url", "x"))));
        assertEquals("host 1 (vpn.example.com): login_page: unknown field \"html\"",
                refusal(edited(root -> host(root, 0).getAsJsonObject("login_page").addProperty("html", "x"))));
        assertEquals("host 1 (vpn.example.com): previous: unknown field \"risk\"",
                refusal(edited(root -> host(root, 0).getAsJsonObject("previous").addProperty("risk", "x"))));
        String longName = "x".repeat(500);
        assertEquals("unknown field \"" + "x".repeat(40) + "...\"", refusal(edited(root -> root.addProperty(longName, 1))));
    }

    @Test
    void countsMustBeWholeAndNotNegative() {
        assertEquals("host 1 (vpn.example.com): stealer is not a whole number of 0 or more",
                refusal(edited(root -> host(root, 0).addProperty("stealer", -1))));
        assertEquals("host 1 (vpn.example.com): work_accounts is not a whole number of 0 or more",
                refusal(edited(root -> host(root, 0).addProperty("work_accounts", 1.5))));
        assertEquals("host 1 (vpn.example.com): personal_accounts is not a whole number of 0 or more",
                refusal(edited(root -> host(root, 0).addProperty("personal_accounts", "3"))));
        assertEquals("host 1 (vpn.example.com): stealer is not a whole number of 0 or more",
                refusal(edited(root -> host(root, 0).addProperty("stealer", 3_000_000_000L))));
        assertEquals("host 1 (vpn.example.com): db_records is missing",
                refusal(edited(root -> host(root, 0).remove("db_records"))));
        assertEquals("host 1 (vpn.example.com): breach_sources: count is not a whole number of 0 or more",
                refusal(edited(root -> host(root, 0).getAsJsonArray("breach_sources").get(0).getAsJsonObject().addProperty("count", -2))));
        assertEquals("host 1 (vpn.example.com): previous: db_records is not a whole number of 0 or more",
                refusal(edited(root -> host(root, 0).getAsJsonObject("previous").addProperty("db_records", -2))));
        assertEquals("host 3 (old.example.com): a failed check has no counts",
                refusal(edited(root -> host(root, 2).addProperty("stealer", 4))));
        assertEquals("host 4 (new.example.com): a host not checked yet has no findings",
                refusal(edited(root -> host(root, 3).getAsJsonArray("findings").add(new JsonObject()))));
    }

    @Test
    void namesStatusesAndTimesMustBeValid() {
        assertEquals("host 1: host \"10.0.0.1\" is not a host name", refusal(edited(root -> host(root, 0).addProperty("host", "10.0.0.1"))));
        assertEquals("host 1 (vpn.example.com): host is not under its domain other.org",
                refusal(edited(root -> host(root, 0).addProperty("domain", "other.org"))));
        assertEquals("host 1 (vpn.example.com): unknown status \"Hacked\"",
                refusal(edited(root -> host(root, 0).addProperty("status", "Hacked"))));
        assertEquals("host 1 (vpn.example.com): status says nothing found but the host has findings",
                refusal(edited(root -> host(root, 0).addProperty("status", "clean"))));
        assertEquals("host 2 (dev.example.com): status says leaks found but the host has no findings",
                refusal(edited(root -> host(root, 1).addProperty("status", "leaks"))));
        assertEquals("host 1 (vpn.example.com): checked_at is not a time",
                refusal(edited(root -> host(root, 0).addProperty("checked_at", "yesterday"))));
        assertEquals("host 1 (vpn.example.com): checked_at is in the future",
                refusal(edited(root -> host(root, 0).addProperty("checked_at", "2027-01-01T00:00:00Z"))));
        assertEquals("host 1 (vpn.example.com): login_page is not one the plugin writes",
                refusal(edited(root -> host(root, 0).getAsJsonObject("login_page").addProperty("type", "<img src=x>"))));
        assertEquals("host 1 (vpn.example.com): login_page is not one the plugin writes",
                refusal(edited(root -> host(root, 0).getAsJsonObject("login_page").addProperty("type", "owa"))));
        assertEquals("host 1 (vpn.example.com): risk is not a risk", refusal(edited(root -> host(root, 0).addProperty("risk", "total"))));
        assertEquals("host 1 (vpn.example.com): in_scope is not true or false",
                refusal(edited(root -> host(root, 0).addProperty("in_scope", "yes"))));
        assertEquals("host 1 (vpn.example.com): findings is not a list", refusal(edited(root -> host(root, 0).addProperty("findings", "x"))));
        assertEquals("host 1 (vpn.example.com): finding 1: name is not text",
                refusal(edited(root -> host(root, 0).getAsJsonArray("findings").get(0).getAsJsonObject().add("name", new JsonArray()))));
        assertEquals("host 1 (vpn.example.com): finding 1: name is too long",
                refusal(edited(root -> host(root, 0).getAsJsonArray("findings").get(0).getAsJsonObject().addProperty("name", "n".repeat(2000)))));
        assertEquals("host 2 is not an object", refusal(edited(root -> root.getAsJsonArray("hosts").set(1, new JsonArray()))));
        assertEquals("note is not text", refusal(edited(root -> root.add("note", new JsonObject()))));
    }

    @Test
    void sizeAndHostCountAreCapped() {
        assertEquals("the file has more than 2 hosts", assertThrows(ResultsImport.Refused.class,
                () -> ResultsImport.parse(export(List.of(leaky, clean, failed)), NOW, 2)).getMessage());
        String big = " ".repeat(ResultsImport.MAX_CHARS + 1);
        assertEquals("the file is too large", refusal(big));
    }

    @Test
    void textFromTheFileIsTextInIssues() throws Exception {
        String json = edited(root -> {
            JsonObject f = host(root, 0).getAsJsonArray("findings").get(0).getAsJsonObject();
            f.addProperty("name", "<script>alert(1)</script>");
            host(root, 0).getAsJsonArray("breach_sources").get(0).getAsJsonObject().addProperty("name", "<img src=x onerror=alert(1)>");
        });
        HostResult v = ResultsImport.parse(json, NOW).rows().get(0);
        List<IssueSpec> issues = IssuePlanner.plan(v, true, new IssueOptions(true, false, Risk.LOW, "https://scan.hirdman.pro"), Set.of());
        assertFalse(issues.isEmpty());
        for (IssueSpec i : issues) {
            assertFalse(i.detail().contains("<img") || i.detail().contains("<script"), i.detail());
            assertTrue(i.detail().contains("&lt;img src=x onerror=alert(1)&gt;"), i.detail());
        }
    }

    // Codes, schema, aliases

    /** The export as 0.2 wrote it: no schema, labels in place of codes. */
    static void asVersion02(JsonObject root) {
        root.remove("schema");
        for (JsonElement el : root.getAsJsonArray("hosts")) {
            JsonObject h = el.getAsJsonObject();
            h.addProperty("status", HostStatus.valueOf(switch (h.get("status").getAsString()) {
                case "found" -> "FOUND";
                case "leaks" -> "CHECKED";
                case "clean" -> "CLEAN";
                default -> "NOT_CHECKED";
            }).label());
            if (!h.get("risk").isJsonNull()) {
                h.addProperty("risk", Risk.valueOf(h.get("risk").getAsString().toUpperCase(java.util.Locale.ROOT)).label());
            }
            if (h.get("login_page") instanceof JsonObject l) {
                LoginPage page = LoginPage.exported(l.get("type").getAsString(), l.get("path").getAsString(), false).orElseThrow();
                l.addProperty("type", page.label());
            }
        }
    }

    @Test
    void theJsonCarriesCodesAndTheSchema() {
        JsonObject root = JsonParser.parseString(export(List.of(leaky, clean, failed, found))).getAsJsonObject();
        assertEquals(2, root.get("schema").getAsInt());
        assertEquals(List.of("leaks", "clean", "failed", "found"),
                List.of(host(root, 0).get("status").getAsString(), host(root, 1).get("status").getAsString(),
                        host(root, 2).get("status").getAsString(), host(root, 3).get("status").getAsString()));
        assertEquals("high", host(root, 0).get("risk").getAsString());
        assertEquals("fortigate_vpn", host(root, 0).getAsJsonObject("login_page").get("type").getAsString());
    }

    @Test
    void anExportOf02ReadsItsLabelsAsAliases() throws Exception {
        String old = edited(ResultsImportTest::asVersion02);
        assertFalse(old.contains("\"schema\""));
        assertTrue(old.contains("Checked (leaks found)") && old.contains("\"High\"") && old.contains("FortiGate SSL VPN"));
        ResultsImport.Imported in = ResultsImport.parse(old, NOW);
        assertEquals(List.of(leaky, clean, failed, found).stream().map(HostResult::host).toList(),
                in.rows().stream().map(HostResult::host).toList());
        assertEquals(clean, in.rows().get(1));
        assertEquals(failed, in.rows().get(2));
        assertEquals(found, in.rows().get(3));
        assertEquals(leaky.login(), in.rows().get(0).login());
        assertEquals(Risk.HIGH, in.rows().get(0).risk());
        assertEquals(0, in.skipped());
    }

    @Test
    void aLabelIsOnlyAnAliasInAFileWithoutASchemaAndACodeOnlyWithOne() {
        assertEquals("host 1 (vpn.example.com): unknown status \"Checked (leaks found)\"",
                refusal(edited(root -> host(root, 0).addProperty("status", "Checked (leaks found)"))));
        assertEquals("host 1 (vpn.example.com): risk is not a risk", refusal(edited(root -> host(root, 0).addProperty("risk", "High"))));
        assertEquals("host 1 (vpn.example.com): login_page is not one the plugin writes",
                refusal(edited(root -> host(root, 0).getAsJsonObject("login_page").addProperty("type", "FortiGate SSL VPN"))));
        assertEquals("host 1 (vpn.example.com): unknown status \"leaks\"", refusal(edited(root -> {
            asVersion02(root);
            host(root, 0).addProperty("status", "leaks");
        })));
        assertEquals("host 1 (vpn.example.com): risk is not a risk", refusal(edited(root -> {
            asVersion02(root);
            host(root, 0).addProperty("risk", "high");
        })));
    }

    @Test
    void theSchemaMustBeAWholeNumberOfTwoOrMore() {
        for (JsonElement bad : List.of(new com.google.gson.JsonPrimitive(1), new com.google.gson.JsonPrimitive(0),
                new com.google.gson.JsonPrimitive(-3), new com.google.gson.JsonPrimitive(2.5),
                new com.google.gson.JsonPrimitive("2"), new JsonArray())) {
            assertEquals("schema is not a whole number of 2 or more", refusal(edited(root -> root.add("schema", bad))), bad.toString());
        }
        assertEquals("schema is not a whole number of 2 or more", refusal(edited(root -> root.add("schema", JsonNull.INSTANCE))));
    }

    @Test
    void aNewerSchemaWithAnUnknownTriageStatusStillImports() throws Exception {
        String json = edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).addProperty("triage", "postponed");
        });
        assertEquals(4, ResultsImport.parse(json, NOW).rows().size());
    }

    @Test
    void aFileOfANewerSchemaSkipsUnknownFieldsAndListsThem() throws Exception {
        String json = edited(root -> {
            root.addProperty("schema", 3);
            root.addProperty("extra", 1);
            host(root, 0).add("importance", new JsonObject());
            host(root, 0).getAsJsonArray("findings").get(0).getAsJsonObject().addProperty("detail", "<b>");
            host(root, 0).getAsJsonArray("breach_sources").get(0).getAsJsonObject().addProperty("url", "x");
            host(root, 0).getAsJsonObject("login_page").addProperty("html", "x");
            host(root, 0).getAsJsonObject("previous").addProperty("risk", "x");
        });
        ResultsImport.Imported in = ResultsImport.parse(json, NOW);
        assertEquals(List.of(leaky, clean, failed, found).stream().map(HostResult::host).toList(),
                in.rows().stream().map(HostResult::host).toList());
        assertEquals(clean, in.rows().get(1));
        assertEquals(leaky.login(), in.rows().get(0).login());
        assertEquals(6, in.skipped());
        assertEquals(List.of("unknown field \"extra\"", "host 1 (vpn.example.com): unknown field \"importance\"",
                "host 1 (vpn.example.com): login_page: unknown field \"html\"",
                "host 1 (vpn.example.com): finding 1: unknown field \"detail\"",
                "host 1 (vpn.example.com): breach_sources: unknown field \"url\"",
                "host 1 (vpn.example.com): previous: unknown field \"risk\""), in.notes());
    }

    @Test
    void aFileOfANewerSchemaSkipsRowsWithAnUnknownStatusOrRisk() throws Exception {
        String json = edited(root -> {
            root.addProperty("schema", 4);
            host(root, 0).addProperty("status", "archived");
            host(root, 0).addProperty("secret", 1);
            host(root, 1).addProperty("risk", "critical");
        });
        ResultsImport.Imported in = ResultsImport.parse(json, NOW);
        assertEquals(List.of("old.example.com", "new.example.com"), in.rows().stream().map(HostResult::host).toList());
        assertEquals(2, in.skipped());
        assertEquals(List.of("host 1 (vpn.example.com): unknown status \"archived\"",
                "host 2 (dev.example.com): risk is not a risk"), in.notes());
    }

    @Test
    void aFileOfANewerSchemaKeepsARowWhoseLoginPageTypeIsUnknownWithoutIt() throws Exception {
        String json = edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).getAsJsonObject("login_page").addProperty("type", "okta_sso");
        });
        ResultsImport.Imported in = ResultsImport.parse(json, NOW);
        assertEquals(4, in.rows().size());
        assertNull(in.rows().get(0).login());
        assertEquals(leaky.sources(), in.rows().get(0).sources());
        assertEquals(clean, in.rows().get(1));
        assertEquals(1, in.skipped());
        assertEquals(List.of("host 1 (vpn.example.com): login_page is not one this version knows, left out"), in.notes());
        assertEquals("host 1 (vpn.example.com): login_page: type is not text", refusal(edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).getAsJsonObject("login_page").add("type", new JsonArray());
        })));
        assertEquals("host 1 (vpn.example.com): login_page is not one the plugin writes", refusal(edited(root ->
                host(root, 0).getAsJsonObject("login_page").addProperty("type", "okta_sso"))));
    }

    @Test
    void aKnownLoginTypeWithAnInvalidPathRefusesEvenInANewerFile() {
        for (String[] bad : new String[][] {{"basic", "/a\nb"}, {"owa", "/remote/login"}, {"password_form", "no-slash"}}) {
            assertEquals("host 1 (vpn.example.com): login_page is not one the plugin writes", refusal(edited(root -> {
                root.addProperty("schema", 3);
                JsonObject l = host(root, 0).getAsJsonObject("login_page");
                l.addProperty("type", bad[0]);
                l.addProperty("path", bad[1]);
            })), bad[0] + " " + bad[1]);
        }
    }

    static final java.util.Map<String, String> LOGIN_PATHS = java.util.Map.ofEntries(java.util.Map.entry("password_form", "/login"),
            java.util.Map.entry("basic", "/"), java.util.Map.entry("ntlm", "/admin/"), java.util.Map.entry("negotiate", "/"),
            java.util.Map.entry("digest", "/"), java.util.Map.entry("adfs", "/adfs/ls/"), java.util.Map.entry("owa", "/owa/"),
            java.util.Map.entry("ecp", "/ecp/"), java.util.Map.entry("fortigate_vpn", "/remote/login"),
            java.util.Map.entry("cisco_anyconnect", "/+cscoe+/"), java.util.Map.entry("ivanti_vpn", "/dana-na/"),
            java.util.Map.entry("globalprotect", "/global-protect/"), java.util.Map.entry("citrix_gateway", "/logon/logonpoint/"),
            java.util.Map.entry("f5_apm", "/my.policy"), java.util.Map.entry("keycloak", "/auth/realms/"),
            java.util.Map.entry("rdweb", "/rdweb/"), java.util.Map.entry("wordpress", "/wp-login.php"),
            java.util.Map.entry("cas", "/cas/login"), java.util.Map.entry("gitlab", "/users/sign_in"),
            java.util.Map.entry("jira", "/login.jsp"), java.util.Map.entry("confluence", "/login.action"),
            java.util.Map.entry("sonicwall_vpn", "/cgi-bin/welcome"), java.util.Map.entry("sophos", "/userportal/"),
            java.util.Map.entry("checkpoint_vpn", "/sslvpn/login/"), java.util.Map.entry("vmware_horizon", "/portal/webclient/"),
            java.util.Map.entry("zimbra", "/zimbra/"), java.util.Map.entry("jenkins", "/login"),
            java.util.Map.entry("entra_id", "/portal/"), java.util.Map.entry("okta", "/"), java.util.Map.entry("google", "/app/"));

    @Test
    void everyLoginCodeAndEveryRiskSurvivesExportThenImport() throws Exception {
        assertEquals(LoginPage.codes().values().stream().collect(java.util.stream.Collectors.toSet()), LOGIN_PATHS.keySet(),
                "a new login code needs a path here");
        List<HostResult> rows = new java.util.ArrayList<>();
        int i = 0;
        for (var e : LOGIN_PATHS.entrySet()) {
            LoginPage page = LoginPage.exported(e.getKey(), e.getValue(), false).orElseThrow(() -> new AssertionError(e.getKey()));
            assertEquals(e.getKey(), page.code());
            rows.add(new HostResult("h" + i++ + ".example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), AT)
                    .withLogin(page));
        }
        for (String severity : List.of("low", "medium", "high")) {
            rows.add(new HostResult("r" + i++ + ".example.com", "example.com", HostStatus.CHECKED, 1, 0, 0, 1,
                    List.of(new Finding("stealer_logs", severity, "tentative", "Leak", null, null, null)), AT));
        }
        List<HostResult> back = ResultsImport.parse(export(rows), NOW).rows();
        assertEquals(rows, back);
        assertEquals(List.of(Risk.LOW, Risk.MEDIUM, Risk.HIGH), back.subList(rows.size() - 3, rows.size()).stream()
                .map(HostResult::risk).toList());
    }

    @Test
    void aFileOfSchema2StillRefusesWhatItDoesNotKnow() {
        assertEquals("host 1 (vpn.example.com): unknown status \"archived\"",
                refusal(edited(root -> host(root, 0).addProperty("status", "archived"))));
        assertEquals("unknown field \"extra\"", refusal(edited(root -> root.addProperty("extra", 1))));
    }

    @Test
    void aNewerSchemaKeepsEveryCheckOfTheKnownFields() {
        assertEquals("host 1 (vpn.example.com): stealer is not a whole number of 0 or more", refusal(edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).addProperty("stealer", -1);
        })));
        assertEquals("host 1 (vpn.example.com): host is not under its domain other.org", refusal(edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).addProperty("domain", "other.org");
        })));
        assertEquals("host 1 (vpn.example.com): finding 1: name is too long", refusal(edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).getAsJsonArray("findings").get(0).getAsJsonObject().addProperty("name", "n".repeat(2000));
        })));
        assertEquals("host 1 (vpn.example.com): status is not text", refusal(edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).add("status", new JsonArray());
        })));
        assertEquals("the file has more than 2 hosts", assertThrows(ResultsImport.Refused.class, () -> ResultsImport.parse(
                edited(root -> root.addProperty("schema", 3)), NOW, 2)).getMessage());
        assertEquals("the file has no host list", refusal("{\"tool\": \"Hirdman Radar\", \"schema\": 3}"));
    }

    @Test
    void onlyAFewNotesAreKeptButEveryOneIsCounted() throws Exception {
        String json = edited(root -> {
            root.addProperty("schema", 3);
            for (JsonElement h : root.getAsJsonArray("hosts")) {
                for (int i = 0; i < 20; i++) {
                    h.getAsJsonObject().addProperty("new" + i, i);
                }
            }
        });
        ResultsImport.Imported in = ResultsImport.parse(json, NOW);
        assertEquals(80, in.skipped());
        assertEquals(ResultsImport.MAX_NOTES, in.notes().size());
    }

    // Duplicates and the clock

    @Test
    void aHostThatRepeatsRefusesTheFileInEveryMode() {
        String again = "host 3 repeats host 1";
        assertEquals(again, refusal(edited(root -> host(root, 2).addProperty("host", "vpn.example.com"))));
        assertEquals(again, refusal(edited(root -> host(root, 2).addProperty("host", "VPN.example.com."))), "after normalizing");
        assertEquals(again, refusal(edited(root -> {
            asVersion02(root);
            host(root, 2).addProperty("host", "vpn.example.com");
        })));
        assertEquals(again, refusal(edited(root -> {
            root.addProperty("schema", 3);
            host(root, 2).addProperty("host", "vpn.example.com");
        })));
        assertEquals(again, refusal(edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).addProperty("status", "archived");
            host(root, 2).addProperty("host", "vpn.example.com");
        })), "a skipped row still counts");
    }

    @Test
    void aCheckTimeBeyondFiveMinutesAheadIsRefusedInEveryMode() throws Exception {
        String later = NOW.plusSeconds(6 * 60).toString();
        String edge = NOW.plusSeconds(5 * 60).toString();
        assertEquals(NOW.plusSeconds(300), ResultsImport.parse(edited(root -> host(root, 0).addProperty("checked_at", edge)), NOW)
                .rows().get(0).checkedAt());
        String msg = "host 1 (vpn.example.com): checked_at is in the future";
        assertEquals(msg, refusal(edited(root -> host(root, 0).addProperty("checked_at", later))));
        assertEquals(msg, refusal(edited(root -> {
            asVersion02(root);
            host(root, 0).addProperty("checked_at", later);
        })));
        assertEquals(msg, refusal(edited(root -> {
            root.addProperty("schema", 3);
            host(root, 0).addProperty("checked_at", later);
        })));
        assertEquals("host 1 (vpn.example.com): previous: checked_at is in the future",
                refusal(edited(root -> host(root, 0).getAsJsonObject("previous").addProperty("checked_at", later))));
    }

    // Strict JSON (idea 091)

    @Test
    void jsonThatIsNotStrictIsRefused() {
        String notJson = "the file is not JSON";
        String ok = export(List.of(clean));
        assertEquals(notJson, refusal(ok.replaceFirst("\\{", "{ // a comment\n")));
        assertEquals(notJson, refusal(ok.replaceFirst("\\{", "{ /* a comment */")));
        assertEquals(notJson, refusal(ok.replace("\"Hirdman Radar\"", "'Hirdman Radar'")));
        assertEquals(notJson, refusal(ok.replace("\"db_records\": 0", "\"db_records\": NaN")));
        assertEquals(notJson, refusal(ok.replace("\"tool\"", "tool")));
        assertEquals(notJson, refusal(ok.replace("\"stealer\": 0", "\"stealer\": 0,")));
        assertEquals(notJson, refusal(ok + " {}"));
        assertEquals(notJson, refusal("# comment\n" + ok));
    }

    @Test
    void theLimitsThemselvesAreAccepted() throws Exception {
        String blank = " ".repeat(ResultsImport.MAX_CHARS);
        assertEquals("the file is empty", refusal(blank));
        assertEquals(2, ResultsImport.parse(export(List.of(leaky, clean)), NOW, 2).rows().size());
        String note = "n".repeat(ResultsImport.MAX_TEXT);
        assertEquals(4, ResultsImport.parse(edited(root -> root.addProperty("note", note)), NOW).rows().size());
        assertEquals("note is too long", refusal(edited(root -> root.addProperty("note", note + "n"))));
    }

    @Test
    void aCountReachesTheIntLimitAndNotOneMore() throws Exception {
        HostResult top = ResultsImport.parse(edited(root -> host(root, 0).addProperty("stealer", Integer.MAX_VALUE)), NOW).rows().get(0);
        assertEquals(Integer.MAX_VALUE, top.stealer());
        assertEquals("host 1 (vpn.example.com): stealer is not a whole number of 0 or more",
                refusal(edited(root -> host(root, 0).addProperty("stealer", Integer.MAX_VALUE + 1L))));
    }

    @Test
    void aNameInAMessageIsCutPastFortyCharacters() {
        String forty = "!".repeat(40);
        String edge = refusal(edited(root -> host(root, 0).addProperty("domain", forty)));
        assertTrue(edge.contains("\"" + forty + "\" is not a host name"), edge);
        String cut = refusal(edited(root -> host(root, 0).addProperty("domain", forty + "!")));
        assertTrue(cut.contains("\"" + forty + "...\" is not a host name"), cut);
    }
}
