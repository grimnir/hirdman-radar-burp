package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;

class ResultsJsonTest {

    static ResultStore sample() {
        ResultStore s = new ResultStore();
        s.apply("example.com", ResultStoreTest.check("vpn.example.com", true, 12, ResultStoreTest.finding("stealer_logs", "high"),
                ResultStoreTest.finding("breached_db_records", "low")), ResultStoreTest.T1);
        s.apply("example.com", ResultStoreTest.check("a.example.com", null, 0), ResultStoreTest.T2);
        s.found("example.com", List.of("blog.example.com"));
        s.apply("other.org", ResultStoreTest.check("x.other.org", true, 0), ResultStoreTest.T2);
        s.apply("example.com", new Check(false, "mail.example.com", 1, 0, 0, 0, 0, true,
                List.of(ResultStoreTest.finding("work_accounts", "high")),
                List.of(ResultStoreTest.src("Collection #1", "2019-01", 2), ResultStoreTest.src("Stealer Logs", null, 1))), ResultStoreTest.T2);
        return s;
    }

    @Test
    void jsonRoundTrip() {
        ResultStore s = sample();
        List<String> errors = new ArrayList<>();
        ResultStore back = ResultsJson.read(ResultsJson.write(s), errors::add);
        assertEquals(s.all(), back.all());
        assertEquals(s.domains(), back.domains());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void loginPagesAreSavedAndCheckedOnLoad() {
        List<String> errors = new ArrayList<>();
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("a.example.com", "b.example.com", "c.example.com"));
        s.apply("example.com", new Check(false, "c.example.com", 0, 0, 0, 0, 1, true, List.of()), java.time.Instant.EPOCH);
        LoginPage vpn = new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login");
        s.noteLogin("a.example.com", vpn);
        s.noteLogin("c.example.com", vpn);
        String json = ResultsJson.write(s);
        assertEquals(vpn, ResultsJson.read(json, errors::add).host("a.example.com").orElseThrow().login());
        assertEquals(vpn, ResultsJson.read(json, errors::add).host("c.example.com").orElseThrow().login());
        assertNull(ResultsJson.read(json, errors::add).host("b.example.com").orElseThrow().login());
        String forged = json.replace("FortiGate SSL VPN", "<img src=x>");
        assertNull(ResultsJson.read(forged, errors::add).host("a.example.com").orElseThrow().login());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void everyLoginLabelIsSavedAndRestoredInTheProjectFormat() {
        List<String> errors = new ArrayList<>();
        ResultStore s = new ResultStore();
        java.util.Map<String, LoginPage> pages = new java.util.LinkedHashMap<>();
        int i = 0;
        java.util.Map<String, String> paths = new java.util.LinkedHashMap<>();
        LoginPageTest.PRODUCTS.forEach((code, p) -> paths.put(code, p[1]));
        LoginPageTest.FEDERATED.keySet().forEach(code -> paths.put(code, "/portal/"));
        paths.put("jenkins", "/login");
        for (var e : paths.entrySet()) {
            String host = "h" + i++ + ".example.com";
            s.found("example.com", List.of(host));
            LoginPage page = LoginPage.exported(e.getKey(), e.getValue(), false).orElseThrow();
            s.noteLogin(host, page);
            pages.put(host, page);
        }
        ResultStore back = ResultsJson.read(ResultsJson.write(s), errors::add);
        pages.forEach((host, page) -> assertEquals(page, back.host(host).orElseThrow().login(), page.label()));
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void emptyOrMissingLoadsEmptyQuietly() {
        List<String> errors = new ArrayList<>();
        assertTrue(ResultsJson.read(null, errors::add).all().isEmpty());
        assertTrue(ResultsJson.read("", errors::add).all().isEmpty());
        assertTrue(errors.isEmpty());
    }

    @Test
    void corruptedJsonLoadsEmpty() {
        for (String bad : new String[] {"{", "[]", "\"x\"", "{\"hosts\":[]}", "{\"v\":1,\"hosts\":5}"}) {
            List<String> errors = new ArrayList<>();
            assertTrue(ResultsJson.read(bad, errors::add).all().isEmpty(), bad);
            assertEquals(List.of("Hirdman Radar: saved results could not be read, starting empty"), errors, bad);
        }
    }

    @Test
    void savedResultsAreReadLeniently() {
        // On purpose: the plugin writes this itself, and a soft reader keeps old data loading. The import of foreign files is strict.
        String json = "{ // note\n v: 3, 'hosts': [{host: 'a.example.com', domain: 'example.com', status: 'CLEAN'}]}";
        List<String> errors = new ArrayList<>();
        assertEquals(List.of("a.example.com"), ResultsJson.read(json, errors::add).all().stream().map(HostResult::host).toList());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void newerFormatLoadsEmpty() {
        List<String> errors = new ArrayList<>();
        assertTrue(ResultsJson.read("{\"v\":4,\"hosts\":[]}", errors::add).all().isEmpty());
        assertEquals(List.of("Hirdman Radar: saved results are from a newer plugin, starting empty"), errors);
    }

    @Test
    void badRowsAreSkippedAndReported() {
        String json = """
                {"v":1,"hosts":[
                  {"host":"ok.example.com","domain":"example.com","status":"CLEAN"},
                  {"host":"<img src=x>.example.com","domain":"example.com","status":"CLEAN"},
                  {"host":"b.example.com","domain":"example.com","status":"PWNED"},
                  {"host":"c.example.com","domain":"<b>","status":"CLEAN"},
                  {"host":"d.example.com","domain":"example.com","status":"CHECKED","stealer":-5,"checked_at":"not a time"},
                  7
                ]}
                """;
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        assertEquals(List.of("ok.example.com", "d.example.com"), s.all().stream().map(HostResult::host).toList());
        HostResult d = s.host("d.example.com").orElseThrow();
        assertEquals(0, d.stealer());
        assertEquals(null, d.checkedAt());
        assertEquals(List.of("Hirdman Radar: skipped 4 saved rows that could not be read"), errors);
    }

    @Test
    void savedDataOverTheSizeLimitIsNotParsed() {
        List<String> errors = new ArrayList<>();
        String json = ResultsJson.write(sample());
        ResultStore s = new ResultStore();
        ResultsJson.readInto(s, json, errors::add, json.length() - 1, 100);
        assertTrue(s.all().isEmpty());
        assertEquals(List.of("Hirdman Radar: saved results are too large to load (" + json.length() + " characters), starting empty"),
                errors);
    }

    @Test
    void rowsPastTheLimitAreNotLoaded() {
        List<String> errors = new ArrayList<>();
        ResultStore s = new ResultStore();
        s.found("example.org", List.of("www.example.org"));
        ResultsJson.readInto(s, ResultsJson.write(sample()), errors::add, Integer.MAX_VALUE, 3);
        assertEquals(3, s.all().size());
        assertEquals(List.of("Hirdman Radar: the project holds more saved rows than the plugin loads (3), the rest were left out"),
                errors);
    }

    @Test
    void aRowWithAnOverlongTextIsSkipped() {
        String name = "n".repeat(ResultsJson.MAX_STRING + 1);
        for (int v : new int[] {2, 3}) {
            String json = "{\"v\":" + v + ",\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\","
                    + "\"status\":\"CHECKED\",\"findings\":[{\"kind\":\"k\",\"severity\":\"high\",\"name\":\"" + name + "\"}]},"
                    + "{\"host\":\"b.example.com\",\"domain\":\"example.com\",\"status\":\"CLEAN\","
                    + "\"later\":\"" + name + "\"},"
                    + "{\"host\":\"c.example.com\",\"domain\":\"example.com\",\"status\":\"CLEAN\"}],"
                    + "\"texts\":[\"" + name + "\"]}";
            List<String> errors = new ArrayList<>();
            ResultStore s = ResultsJson.read(json, errors::add);
            assertEquals(List.of("c.example.com"), s.all().stream().map(HostResult::host).toList(), "v" + v);
            assertEquals(List.of("Hirdman Radar: skipped 2 saved rows that could not be read"), errors, "v" + v);
        }
    }

    @Test
    void writesFormat3WithAHeaderForTheDomain() {
        String json = ResultsJson.write(sample().domain("other.org"));
        assertTrue(json.startsWith("{\"v\":3,\"header\":{},\"texts\":[],\"hosts\":[{\"host\":\"x.other.org\""), json);
    }

    static final java.time.Instant AT1 = java.time.Instant.parse("2026-08-01T10:00:00Z");
    static final java.time.Instant AT2 = java.time.Instant.parse("2026-11-01T10:00:00Z");

    @Test
    void theHistoryIsSavedInTheHeaderAndReadBack() {
        DomainHistory h = DomainHistory.EMPTY.with(new DomainHistory.Entry(AT1, 5, 2, 1, 4, 1, 2, 30))
                .with(new DomainHistory.Entry(AT2, 6, 3, 1, 9, 2, 2, 31));
        String json = ResultsJson.write(sample().domain("other.org"), null, h);
        assertTrue(json.contains("\"history\":[{\"at\":\"2026-08-01T10:00:00Z\",\"hosts\":5,\"leaks\":2,\"high\":1,\"stealer\":4,"
                + "\"work\":1,\"personal\":2,\"db_records\":30}"), json);
        ResultStore s = ResultsJson.read(json, e -> { });
        assertEquals(h, s.history("other.org"));
        assertTrue(s.card("other.org").isEmpty());
    }

    @Test
    void aBlockWithoutAHistoryLoadsWithoutOne() {
        String json = ResultsJson.write(sample().domain("other.org"));
        assertTrue(ResultsJson.read(json, e -> { }).history("other.org").isEmpty());
    }

    @Test
    void anEntryThatIsNoCheckIsSkippedAndOnlyTheLastTwentyLoad() {
        StringBuilder entries = new StringBuilder("1,{\"at\":\"nope\",\"hosts\":1,\"leaks\":1,\"high\":0,\"stealer\":1,\"work\":0,"
                + "\"personal\":0,\"db_records\":0},{\"at\":\"2026-08-01T10:00:00Z\",\"hosts\":-1}");
        for (int i = 0; i < 25; i++) {
            entries.append(",{\"at\":\"2026-08-").append(String.format("%02d", i + 1)).append("T10:00:00Z\",\"hosts\":1,\"leaks\":1,")
                    .append("\"high\":0,\"stealer\":").append(i).append(",\"work\":0,\"personal\":0,\"db_records\":0,\"x\":1}");
        }
        String json = "{\"v\":3,\"header\":{\"domain\":\"example.com\",\"history\":[" + entries + "]},\"hosts\":[{\"host\":\"a.example.com\","
                + "\"domain\":\"example.com\",\"status\":\"CLEAN\"}]}";
        List<String> errors = new ArrayList<>();
        List<DomainHistory.Entry> e = ResultsJson.read(json, errors::add).history("example.com").entries();
        assertEquals(20, e.size());
        assertEquals(5, e.get(0).stealer());
        assertEquals(24, e.get(19).stealer());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void format3SkipsFieldsItDoesNotKnow() {
        String json = """
                {"v":3,"header":{"card":{"owner":"x"},"history":[1,2]},"later":[{"a":1}],"texts":[],"hosts":[
                  {"host":"a.example.com","domain":"example.com","status":"CHECKED","stealer":2,"priority":"high",
                   "triage":{"state":"done","note":"n"},"findings":[{"kind":"stealer_logs","name":"N","extra":true}],
                   "sources":[{"name":"S","count":1,"extra":"x"}],"previous":{"stealer":1,"checked_at":"2026-11-17T10:00:00Z",
                   "extra":5}},
                  {"host":"b.example.com","domain":"example.com","status":"CLEAN","root_db":{"records":3}}
                ]}
                """;
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        assertEquals(List.of("a.example.com", "b.example.com"), s.all().stream().map(HostResult::host).toList());
        HostResult a = s.host("a.example.com").orElseThrow();
        assertEquals(2, a.stealer());
        assertEquals("N", a.findings().get(0).name());
        assertEquals("S", a.sources().get(0).name());
        assertEquals(1, a.previous().stealer());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void format3ToleratesAHeaderOfAnotherShape() {
        for (String header : List.of("5", "null", "[]", "\"x\"")) {
            String json = "{\"v\":3,\"header\":" + header + ",\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\","
                    + "\"status\":\"CLEAN\"}]}";
            List<String> errors = new ArrayList<>();
            assertEquals(1, ResultsJson.read(json, errors::add).all().size(), header);
            assertTrue(errors.isEmpty(), header + " " + errors);
        }
    }

    @Test
    void format3ShowsARowWithAnUnknownStatusAsNotCheckedYet() {
        String json = """
                {"v":3,"hosts":[
                  {"host":"a.example.com","domain":"example.com","status":"QUEUED","stealer":7,"db_records":3,
                   "findings":[{"kind":"stealer_logs","name":"N"}],"checked_at":"2026-11-17T10:00:00Z",
                   "previous":{"stealer":1,"checked_at":"2026-11-16T10:00:00Z"},"replayed":true},
                  {"host":"b.example.com","domain":"example.com","status":"CLEAN"},
                  {"host":"c.example.com","domain":"example.com","status":7}
                ]}
                """;
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        assertEquals(List.of("a.example.com", "b.example.com", "c.example.com"),
                s.all().stream().map(HostResult::host).toList());
        HostResult a = s.host("a.example.com").orElseThrow();
        assertEquals(HostStatus.FOUND, a.status());
        assertEquals("Not checked yet", a.status().label());
        assertEquals(0, a.stealer());
        assertEquals(0, a.dbRecords());
        assertTrue(a.findings().isEmpty());
        assertNull(a.previous());
        assertTrue(!a.replayed());
        assertEquals(HostStatus.FOUND, s.host("c.example.com").orElseThrow().status());
        assertEquals(HostStatus.CLEAN, s.host("b.example.com").orElseThrow().status());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void format3StillSkipsARowWithoutAStatusOrAValidHost() {
        String json = """
                {"v":3,"hosts":[
                  {"host":"a.example.com","domain":"example.com"},
                  {"host":"b.example.com","domain":"example.com","status":{"name":"CLEAN"}},
                  {"host":"<b>","domain":"example.com","status":"QUEUED"},
                  {"host":"x.other.org","domain":"example.com","status":"QUEUED"},
                  {"host":"ok.example.com","domain":"example.com","status":"QUEUED"}
                ]}
                """;
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        assertEquals(List.of("ok.example.com"), s.all().stream().map(HostResult::host).toList());
        assertEquals(List.of("Hirdman Radar: skipped 4 saved rows that could not be read"), errors);
    }

    @Test
    void writesTheGivenRowsOnly() {
        ResultStore s = sample();
        ResultStore back = ResultsJson.read(ResultsJson.write(s.domain("other.org")), e -> { });
        assertEquals(s.domain("other.org"), back.all());
    }

    @Test
    void oddVersionNumbersAreUnreadable() {
        for (String v : List.of("1e99999", "1.9", "4294967297", "-1", "1E0")) {
            List<String> errors = new ArrayList<>();
            ResultStore store = ResultsJson.read("{\"v\":" + v + ",\"hosts\":[]}", errors::add);
            assertTrue(store.all().isEmpty(), v);
            assertEquals(List.of("Hirdman Radar: saved results could not be read, starting empty"), errors, v);
        }
    }

    @Test
    void textsEveryFindingOfAKindRepeatsAreSavedOnce() {
        String background = "<p>" + "Why this matters. ".repeat(40) + "</p>";
        String remediation = "<p>" + "What to do. ".repeat(20) + "</p>";
        ResultStore s = new ResultStore();
        for (String host : List.of("a.example.com", "b.example.com", "c.example.com")) {
            Finding f = new Finding("stealer_logs", "high", "tentative", "Stealer", "<p>" + host + "</p>", background, remediation);
            s.apply("example.com", new Check(false, host, 0, 0, 0, 0, 1, true, List.of(f)), ResultStoreTest.T1);
        }
        String json = ResultsJson.write(s);
        assertTrue(json.contains("\"v\":3"), json);
        assertEquals(1, json.split(java.util.regex.Pattern.quote(background), -1).length - 1);
        assertEquals(1, json.split(java.util.regex.Pattern.quote(remediation), -1).length - 1);
        List<String> errors = new ArrayList<>();
        assertEquals(s.all(), ResultsJson.read(json, errors::add).all());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void replayAndReviewAreSavedAndOlderRowsLoadWithout() {
        ResultStore s = new ResultStore();
        Finding f = new Finding("stealer_logs", "high", "tentative", "N", "<p>d</p>", "<p>b</p>", "<p>r</p>", "A full review shows more.");
        s.apply("example.com", new Check(false, "vpn.example.com", 0, 0, 0, 0, 1, true, List.of(f, f), List.of(),
                "2026-11-17T08:30:00Z", true), ResultStoreTest.T2);
        String json = ResultsJson.write(s);
        assertEquals(1, json.split("A full review shows more", -1).length - 1, json);
        List<String> errors = new ArrayList<>();
        HostResult back = ResultsJson.read(json, errors::add).host("vpn.example.com").orElseThrow();
        assertEquals(s.host("vpn.example.com").orElseThrow(), back);
        assertTrue(back.replayed());
        assertEquals("A full review shows more.", back.findings().get(0).review());
        assertTrue(errors.isEmpty(), errors.toString());
        ResultStore plain = sample();
        assertTrue(!ResultsJson.write(plain).contains("replayed") && !ResultsJson.write(plain).contains("review"));
    }

    @Test
    void resultsSavedByTheFirstFormatStillLoad() {
        String json = """
                {"v":1,"hosts":[{"host":"vpn.example.com","domain":"example.com","status":"CHECKED","stealer":2,
                  "findings":[{"kind":"stealer_logs","severity":"high","confidence":"tentative","name":"N",
                    "detail":"<p>d</p>","background":"<p>b</p>","remediation":"<p>r</p>"}],
                  "checked_at":"2026-11-17T10:00:00Z"}]}
                """;
        List<String> errors = new ArrayList<>();
        HostResult r = ResultsJson.read(json, errors::add).host("vpn.example.com").orElseThrow();
        assertEquals(List.of(new Finding("stealer_logs", "high", "tentative", "N", "<p>d</p>", "<p>b</p>", "<p>r</p>")),
                r.findings());
        assertEquals(2, r.stealer());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void aTextNumberOutsideTheTableLoadsAsNoText() {
        String json = """
                {"v":2,"texts":["<p>b</p>",5],"hosts":[{"host":"vpn.example.com","domain":"example.com","status":"CHECKED",
                  "findings":[{"kind":"stealer_logs","name":"N","background":0,"remediation":2},
                              {"kind":"work_accounts","name":"W","background":1,"remediation":1.5},
                              {"kind":"personal_accounts","name":"P","background":-1,"remediation":{}}]}]}
                """;
        List<String> errors = new ArrayList<>();
        List<Finding> fs = ResultsJson.read(json, errors::add).host("vpn.example.com").orElseThrow().findings();
        assertEquals("<p>b</p>", fs.get(0).background());
        assertNull(fs.get(0).remediation());
        for (Finding f : fs.subList(1, 3)) {
            assertNull(f.background(), f.kind());
            assertNull(f.remediation(), f.kind());
        }
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void breachSourcesAreSaved() {
        String json = ResultsJson.write(sample());
        assertTrue(json.contains("\"sources\":[{\"name\":\"Collection #1\",\"date\":\"2019-01\",\"count\":2}"), json);
        HostResult back = ResultsJson.read(json, e -> { }).host("mail.example.com").orElseThrow();
        assertEquals("2019-01", back.latestBreach());
    }

    @Test
    void aRowOutsideItsDomainIsSkippedAndACheckTimeInTheFutureIsBroughtToNow() {
        Instant soon = Instant.now().plus(Duration.ofMinutes(2)).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        String json = """
                {"v":1,"hosts":[
                  {"host":"x.other.org","domain":"example.com","status":"CLEAN"},
                  {"host":"example.com.evil.org","domain":"example.com","status":"CLEAN"},
                  {"host":"a.example.com","domain":"example.com","status":"CLEAN","checked_at":"2999-01-01T00:00:00Z"},
                  {"host":"b.example.com","domain":"example.com","status":"CLEAN","checked_at":"2020-01-01T00:00:00Z"},
                  {"host":"example.com","domain":"example.com","status":"CLEAN","checked_at":"%s"},
                  {"host":"c.example.com","domain":"example.com","status":"CLEAN","checked_at":"%s"}
                ]}
                """.formatted(Instant.now().plus(Duration.ofHours(1)), soon);
        List<String> errors = new ArrayList<>();
        Instant before = Instant.now();
        ResultStore s = ResultsJson.read(json, errors::add);
        Instant after = Instant.now();
        assertEquals(List.of("a.example.com", "b.example.com", "example.com", "c.example.com"), s.all().stream().map(HostResult::host).toList());
        Instant far = s.host("a.example.com").orElseThrow().checkedAt();
        assertTrue(far != null && !far.isBefore(before) && !far.isAfter(after), "a check time far ahead becomes now: " + far);
        assertEquals(Instant.parse("2020-01-01T00:00:00Z"), s.host("b.example.com").orElseThrow().checkedAt());
        Instant hour = s.host("example.com").orElseThrow().checkedAt();
        assertTrue(hour != null && !hour.isAfter(after));
        // A clock a few minutes ahead is left as it is.
        assertEquals(soon, s.host("c.example.com").orElseThrow().checkedAt());
        assertEquals(List.of("Hirdman Radar: skipped 2 saved rows that could not be read"), errors);
    }

    @Test
    void theLimitsThemselvesStillLoad() {
        List<String> errors = new ArrayList<>();
        String json = ResultsJson.write(sample());
        ResultStore s = new ResultStore();
        int rows = sample().all().size();
        ResultsJson.readInto(s, json, errors::add, json.length(), rows);
        assertEquals(rows, s.all().size());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void aTextOfExactlyTheStringLimitIsKept() {
        String name = "n".repeat(ResultsJson.MAX_STRING);
        String json = "{\"v\":3,\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\",\"status\":\"CHECKED\","
                + "\"findings\":[{\"kind\":\"k\",\"severity\":\"high\",\"name\":\"" + name + "\",\"background\":0}],"
                + "\"" + name + "\":1}],\"texts\":[\"" + name + "\"]}";
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        HostResult a = s.host("a.example.com").orElseThrow();
        // The finding cuts its texts to 10,000 characters; the 20,000 saved ones were read, not dropped.
        assertEquals("n".repeat(10_000), a.findings().get(0).background());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void anOldRowWithRepeatedKindsLoadsWithOneFindingPerKind() {
        String json = "{\"v\":3,\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\",\"status\":\"CHECKED\","
                + "\"findings\":[{\"kind\":\"stealer_logs\",\"severity\":\"high\",\"name\":\"First\"},"
                + "{\"kind\":\"stealer_logs\",\"severity\":\"low\",\"name\":\"Again\"},"
                + "{\"kind\":\"work_accounts\",\"severity\":\"high\",\"name\":\"Work\"}]}]}";
        List<String> errors = new ArrayList<>();
        HostResult a = ResultsJson.read(json, errors::add).host("a.example.com").orElseThrow();
        assertEquals(List.of("First", "Work"), a.findings().stream().map(f -> f.name()).toList());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void anUnknownFieldNameOverTheStringLimitSkipsTheRow() {
        String key = "k".repeat(ResultsJson.MAX_STRING + 1);
        String json = "{\"v\":3,\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\",\"status\":\"CLEAN\","
                + "\"" + key + "\":1}]}";
        List<String> errors = new ArrayList<>();
        assertTrue(ResultsJson.read(json, errors::add).all().isEmpty());
        assertEquals(List.of("Hirdman Radar: skipped 1 saved rows that could not be read"), errors);
    }

    static final String ROW = "{\"host\":\"%s.example.com\",\"domain\":\"example.com\",\"status\":\"CLEAN\"}";

    static String rows(int n) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(ROW.formatted("h" + i));
        }
        return String.join(",", out);
    }

    static List<String> hosts(ResultStore s) {
        return s.all().stream().map(HostResult::host).toList();
    }

    @Test
    void aBlockCutShortAddsNoRowAtAll() {
        // Rows are kept until the whole block has been read: a cut block loads nothing, as before.
        for (String cut : List.of("{\"v\":3,\"texts\":[],\"hosts\":[" + rows(3), "{\"v\":3,\"texts\":[],\"hosts\":[" + rows(3) + "]",
                "{\"v\":3,\"texts\":[],\"hosts\":[" + rows(3) + ",{\"host\":\"x.exa", "{\"v\":3,\"texts\":[],\"hosts\":[" + rows(3) + "]} x")) {
            List<String> errors = new ArrayList<>();
            ResultStore s = new ResultStore();
            s.found("other.org", List.of("a.other.org"));
            ResultsJson.readInto(s, cut, errors::add);
            assertEquals(List.of("a.other.org"), hosts(s), cut);
            assertEquals(List.of("Hirdman Radar: saved results could not be read, starting empty"), errors, cut);
        }
    }

    @Test
    void readingStopsAtTheRowLimitWithoutReadingTheRest() {
        // Past the limit nothing more is parsed, so even a broken tail is not reached.
        String json = "{\"v\":3,\"texts\":[],\"hosts\":[" + rows(5) + ",{broken";
        List<String> errors = new ArrayList<>();
        ResultStore s = new ResultStore();
        ResultsJson.readInto(s, json, errors::add, Integer.MAX_VALUE, 3);
        assertEquals(List.of("h0.example.com", "h1.example.com", "h2.example.com"), hosts(s));
        assertEquals(List.of("Hirdman Radar: the project holds more saved rows than the plugin loads (3), the rest were left out"),
                errors);
    }

    @Test
    void fieldsLoadInAnyOrder() {
        String json = "{\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\",\"status\":\"CHECKED\","
                + "\"findings\":[{\"kind\":\"stealer_logs\",\"name\":\"N\",\"background\":1}]},"
                + "{\"host\":\"b.example.com\",\"domain\":\"example.com\",\"status\":\"QUEUED\"}],"
                + "\"later\":{\"x\":[1,2]},\"texts\":[\"<p>a</p>\",\"<p>b</p>\"],\"header\":{},\"v\":3}";
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        assertEquals(List.of("a.example.com", "b.example.com"), hosts(s));
        assertEquals("<p>b</p>", s.host("a.example.com").orElseThrow().findings().get(0).background());
        // Read as format 3 although "v" came last: the unknown status loads as Not checked yet.
        assertEquals(HostStatus.FOUND, s.host("b.example.com").orElseThrow().status());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void aVersionOrTextsAfterTheRowsReadThemAgain() {
        // The plugin writes v, texts, hosts; a second "texts" after the rows is the one that counts, as in any JSON reader.
        String json = "{\"v\":2,\"texts\":[\"old\"],\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\","
                + "\"status\":\"CHECKED\",\"findings\":[{\"kind\":\"k\",\"name\":\"N\",\"background\":0}]},"
                + "{\"host\":\"b.example.com\",\"domain\":\"example.com\",\"status\":\"QUEUED\"}],"
                + "\"texts\":[\"new\"],\"v\":3}";
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        assertEquals("new", s.host("a.example.com").orElseThrow().findings().get(0).background());
        assertEquals(HostStatus.FOUND, s.host("b.example.com").orElseThrow().status());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void theLastHostsListCounts() {
        String json = "{\"v\":3,\"texts\":[],\"hosts\":[" + ROW.formatted("first") + "],\"hosts\":[" + ROW.formatted("last") + "]}";
        assertEquals(List.of("last.example.com"), hosts(ResultsJson.read(json, e -> { })));
        String notList = "{\"v\":3,\"texts\":[],\"hosts\":[" + ROW.formatted("first") + "],\"hosts\":5}";
        List<String> errors = new ArrayList<>();
        assertTrue(ResultsJson.read(notList, errors::add).all().isEmpty());
        assertEquals(List.of("Hirdman Radar: saved results could not be read, starting empty"), errors);
    }

    @Test
    void aNewerBlockIsNotReadWhereverItsVersionStands() {
        for (String json : List.of("{\"v\":4,\"hosts\":[" + rows(2) + "]}", "{\"hosts\":[" + rows(2) + "],\"v\":4}")) {
            List<String> errors = new ArrayList<>();
            assertTrue(ResultsJson.read(json, errors::add).all().isEmpty(), json);
            assertEquals(List.of("Hirdman Radar: saved results are from a newer plugin, starting empty"), errors, json);
        }
    }

    @Test
    void longTextsOutsideTheRowsDoNotMatter() {
        String name = "n".repeat(ResultsJson.MAX_STRING + 1);
        String json = "{\"v\":3,\"note\":\"" + name + "\",\"header\":{\"" + name + "\":1},\"hosts\":[" + rows(1) + "]}";
        List<String> errors = new ArrayList<>();
        assertEquals(List.of("h0.example.com"), hosts(ResultsJson.read(json, errors::add)));
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test
    void aRowNestedTooDeeplyMakesTheBlockUnreadable() {
        // The JSON reader stops at a nesting depth of 255, so a forged row cannot exhaust the stack.
        String deep = "[".repeat(300) + "]".repeat(300);
        String json = "{\"v\":3,\"texts\":[],\"hosts\":[" + rows(1) + ",{\"host\":\"a.example.com\",\"x\":" + deep + "}]}";
        List<String> errors = new ArrayList<>();
        assertTrue(ResultsJson.read(json, errors::add).all().isEmpty());
        assertEquals(List.of("Hirdman Radar: saved results could not be read, starting empty"), errors);
    }
}
