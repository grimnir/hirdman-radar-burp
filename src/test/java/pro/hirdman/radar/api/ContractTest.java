package pro.hirdman.radar.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/**
 * The plugin's parsers against the examples of the server's API document (src/test/resources/api-v1, made by
 * {@code ./gradlew updateContract}): every example is read, a field a newer server adds changes nothing, and a field
 * the document calls optional may be missing.
 */
class ContractTest {

    static final Path DIR = Path.of("src/test/resources/api-v1");

    /** Fields the document says an older server does not send. */
    static final Set<String> OPTIONAL = Set.of("scanned_at", "replayed", "review", "hosts_left", "announcement",
            "latest_plugin_version", "release_url", "acceptable_use", "code");

    static Map<String, JsonObject> fixtures() throws IOException {
        Map<String, JsonObject> all = new TreeMap<>();
        try (var files = Files.list(DIR)) {
            for (Path p : files.filter(f -> f.toString().endsWith(".json")).toList()) {
                String name = p.getFileName().toString().replace(".json", "");
                all.put(name, JsonParser.parseString(Files.readString(p, StandardCharsets.UTF_8)).getAsJsonObject());
            }
        }
        return all;
    }

    /** What the plugin makes of one example: the parsed value, comparable with equals. */
    static Object parse(String name, JsonObject json) throws Exception {
        String body = json.toString();
        RadarClient client = new RadarClient(ConnectionSettings.of("https://scan.hirdman.pro"),
                (m, u, h, b, t) -> new Reply(200, Map.of(), body));
        return switch (name) {
            case "get-api-v1-meta" -> client.meta();
            case "get-api-v1-subdomains-domain-x-rescan-true" -> client.subdomains("example.com", false);
            case "get-api-v1-jobs-id-after-n" -> {
                JobPage page = client.poll("j1", 0);
                List<Object> parts = new ArrayList<>(List.of(page.next(), page.done()));
                for (JobEvent e : page.events()) {
                    parts.add(List.of(e.seq(), e.event(), ServerEvent.parse(e)));
                }
                yield parts;
            }
            case "check-events-in-api-v1" -> ServerEvent.parse(new JobEvent(1, "subdomain_check", json));
            case "errors-and-retries" -> {
                ApiException e = ApiException.http(new Reply(429, Map.of(), body));
                yield List.of(e.kind(), e.status(), String.valueOf(e.serverMessage()));
            }
            default -> throw new AssertionError("a new example in the document: add it to ContractTest.parse: " + name);
        };
    }

    /** What must not depend on an optional field: the parse with the optional values left out. */
    static Object shape(Object parsed) {
        if (parsed instanceof Optional<?> o) {
            return o.map(ContractTest::shape).orElse("DROPPED");
        }
        if (parsed instanceof ServerEvent.Check c) {
            return List.of(c.root(), c.domain(), c.hcCorpFound(), c.hcOriginFound(), c.dbEmailCount(), c.dbUrlCount(),
                    c.stealerCount(), c.checked(), c.breachSources(),
                    c.findings().stream().map(f -> List.of(String.valueOf(f.kind()), String.valueOf(f.severity()),
                            String.valueOf(f.name()), String.valueOf(f.detail()), String.valueOf(f.background()),
                            String.valueOf(f.remediation()))).toList());
        }
        if (parsed instanceof Meta m) {
            return List.of(m.apiVersion(), m.minPluginVersion(), m.keyName(), m.limits().maxHosts(), m.limits().hostsPerSec(),
                    m.limits().hostsPerHour(), m.notes().database(), m.notes().coverage(), m.notes().countsOnly());
        }
        if (parsed instanceof List<?> l) {
            return l.stream().map(ContractTest::shape).toList();
        }
        return parsed;
    }

    static JsonElement copy(JsonElement e) {
        return e.deepCopy();
    }

    /** What a newer server may add: one of every JSON type, the structured ones holding objects too. */
    static List<JsonElement> future() {
        JsonArray array = new JsonArray();
        array.add(1);
        array.add("a");
        array.add(JsonNull.INSTANCE);
        JsonObject inArray = new JsonObject();
        inArray.addProperty("k", 1);
        array.add(inArray);
        JsonObject nested = new JsonObject();
        JsonObject inner = new JsonObject();
        inner.addProperty("n", 1);
        nested.add("k", inner);
        return List.of(new JsonPrimitive("text"), new JsonPrimitive(42), new JsonPrimitive(1.5), new JsonPrimitive(true),
                JsonNull.INSTANCE, array, nested);
    }

    /** Adds {@code x_future} to every object, the ones inside arrays and inside other objects included. */
    static void addFuture(JsonElement e, JsonElement value) {
        if (e.isJsonObject()) {
            JsonObject o = e.getAsJsonObject();
            for (JsonElement child : new ArrayList<>(o.asMap().values())) {
                addFuture(child, value);
            }
            o.add("x_future", copy(value));
        } else if (e.isJsonArray()) {
            e.getAsJsonArray().forEach(child -> addFuture(child, value));
        }
    }

    /** Every object that holds an optional field, in a fixed order. */
    static void holders(JsonElement e, List<JsonObject> out) {
        if (e.isJsonObject()) {
            JsonObject o = e.getAsJsonObject();
            if (o.keySet().stream().anyMatch(OPTIONAL::contains)) {
                out.add(o);
            }
            o.asMap().values().forEach(child -> holders(child, out));
        } else if (e.isJsonArray()) {
            e.getAsJsonArray().forEach(child -> holders(child, out));
        }
    }

    @Test
    void everyExampleOfTheDocumentIsReadByThePlugin() throws Exception {
        Map<String, JsonObject> all = fixtures();
        assertEquals(5, all.size(), "examples in " + DIR + ": " + all.keySet());
        for (Map.Entry<String, JsonObject> f : all.entrySet()) {
            Object parsed = parse(f.getKey(), f.getValue());
            assertNotNull(parsed, f.getKey());
            assertNotEquals("DROPPED", shape(parsed), f.getKey() + " was dropped");
        }
    }

    @Test
    void theExamplesSayWhatThePluginReads() throws Exception {
        Map<String, JsonObject> all = fixtures();
        Meta meta = (Meta) parse("get-api-v1-meta", all.get("get-api-v1-meta"));
        assertEquals(new Meta.Limits(50, 1.5, 300, 300), meta.limits());
        assertEquals("0.2.0", meta.latestPluginVersion());
        assertEquals("Checks are slower today.", meta.notes().announcement());
        ServerEvent.Check check = (ServerEvent.Check) ((Optional<?>) parse("check-events-in-api-v1",
                all.get("check-events-in-api-v1"))).orElseThrow();
        assertEquals("vpn.example.com", check.domain());
        assertTrue(check.checked());
        assertFalse(check.wasReplayed());
        assertEquals(4, check.stealerCount());
        assertEquals("stealer_logs", check.findings().get(0).kind());
        JobPage page = new RadarClient(ConnectionSettings.of("https://scan.hirdman.pro"),
                (m, u, h, b, t) -> new Reply(200, Map.of(), all.get("get-api-v1-jobs-id-after-n").toString()))
                .poll("j1", 0);
        assertEquals(2, page.next());
        assertFalse(page.done());
        assertEquals(List.of("queued", "scan_started"), page.events().stream().map(JobEvent::event).toList());
        assertEquals(new ServerEvent.Queued(1, 40), ServerEvent.parse(page.events().get(0)).orElseThrow());
        assertEquals(new ServerEvent.ScanStarted(null, false), ServerEvent.parse(page.events().get(1)).orElseThrow());
        SubdomainList list = (SubdomainList) parse("get-api-v1-subdomains-domain-x-rescan-true",
                all.get("get-api-v1-subdomains-domain-x-rescan-true"));
        assertEquals(new SubdomainList("example.com", List.of(new SubdomainList.Subdomain("vpn.example.com", 3),
                new SubdomainList.Subdomain("blog.example.com", 0)), List.of("crtsh")), list);
        assertEquals(List.of(ApiException.Kind.HTTP, 429, "hourly limit without a key: 300 hosts per hour"),
                parse("errors-and-retries", all.get("errors-and-retries")));
    }

    @Test
    void aFieldANewerServerAddsChangesNothing() throws Exception {
        for (Map.Entry<String, JsonObject> f : fixtures().entrySet()) {
            Object expected = parse(f.getKey(), f.getValue());
            List<JsonElement> values = future();
            for (int i = 0; i < values.size(); i++) {
                JsonObject extended = f.getValue().deepCopy();
                addFuture(extended, values.get(i));
                assertTrue(extended.toString().contains("x_future"), f.getKey());
                assertEquals(expected, parse(f.getKey(), extended), f.getKey() + " with x_future #" + i);
            }
        }
    }

    @Test
    void everyOptionalFieldMayBeMissingOneAtATime() throws Exception {
        Set<String> seen = new TreeSet<>();
        for (Map.Entry<String, JsonObject> f : fixtures().entrySet()) {
            Object baseline = parse(f.getKey(), f.getValue());
            List<JsonObject> holders = new ArrayList<>();
            holders(f.getValue(), holders);
            for (int h = 0; h < holders.size(); h++) {
                for (String field : OPTIONAL) {
                    if (!holders.get(h).has(field)) {
                        continue;
                    }
                    seen.add(field);
                    JsonObject cut = f.getValue().deepCopy();
                    List<JsonObject> copies = new ArrayList<>();
                    holders(cut, copies);
                    copies.get(h).remove(field);
                    Object without = parse(f.getKey(), cut);
                    assertEquals(shape(baseline), shape(without), f.getKey() + " without " + field);
                    effect(field, without);
                }
            }
        }
        // A field no example holds would pass without a check.
        assertEquals(new TreeSet<>(OPTIONAL), seen);
    }

    /** A missing optional field reads as "not sent", not as zero or as a broken event. */
    static void effect(String field, Object parsed) {
        Instant now = Instant.parse("2026-11-26T00:00:00Z");
        switch (field) {
            case "hosts_left" -> assertNull(((Meta) parsed).limits().hostsLeft());
            case "announcement" -> assertNull(((Meta) parsed).notes().announcement());
            case "latest_plugin_version" -> assertNull(((Meta) parsed).latestPluginVersion());
            case "release_url" -> assertNull(((Meta) parsed).releaseUrl());
            case "replayed" -> assertFalse(((ServerEvent.Check) ((Optional<?>) parsed).orElseThrow()).wasReplayed());
            case "scanned_at" -> assertEquals(now,
                    ((ServerEvent.Check) ((Optional<?>) parsed).orElseThrow()).checkedAt(now));
            case "review" -> assertNull(((ServerEvent.Check) ((Optional<?>) parsed).orElseThrow()).findings().get(0).review());
            default -> { }
        }
    }

    @Test
    void thePluginsOwnSamplesAreTheDocumentsExamples() throws Exception {
        Map<String, JsonObject> all = fixtures();
        assertEquals(all.get("get-api-v1-jobs-id-after-n"), JsonParser.parseString(ResponsesTest.PAGE));
        assertEquals(all.get("get-api-v1-subdomains-domain-x-rescan-true"), JsonParser.parseString(ResponsesTest.SUBDOMAINS));
    }

    @Test
    void theSourceNoteHoldsTheHashOfTheDocument() throws IOException {
        String note = Files.readString(DIR.resolve("SOURCE.txt"), StandardCharsets.UTF_8);
        assertTrue(note.lines().anyMatch(l -> l.matches("sha256 [0-9a-f]{64}")), note);
    }
}
