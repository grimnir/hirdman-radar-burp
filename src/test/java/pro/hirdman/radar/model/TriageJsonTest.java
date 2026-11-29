package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.Json;
import pro.hirdman.radar.model.Triage.Status;

class TriageJsonTest {

    /** What a plugin of this series without triage reads a row as: the Gson shape of its Row, unknown fields skipped. */
    private record OlderRow(String host, String domain, String status, int stealer) {
    }

    private record OlderBlock(int v, List<OlderRow> hosts) {
    }

    private static ResultStore store() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("a.example.com", "b.example.com", "c.example.com"));
        s.triage(List.of("a.example.com"), t -> new Triage(Status.IN_PROGRESS, "asked the client\nsecond line"));
        s.triage(List.of("b.example.com"), t -> new Triage(Status.IGNORED, ""));
        return s;
    }

    private static JsonObject host(String json, String name) {
        JsonArray hosts = Json.GSON.fromJson(json, JsonObject.class).getAsJsonArray("hosts");
        for (var e : hosts) {
            if (e.getAsJsonObject().get("host").getAsString().equals(name)) {
                return e.getAsJsonObject();
            }
        }
        throw new AssertionError(name);
    }

    @Test
    void triageRoundTripsInTheProjectBlock() {
        List<String> errors = new ArrayList<>();
        ResultStore s = store();
        ResultStore back = ResultsJson.read(ResultsJson.write(s), errors::add);
        assertEquals(List.of(), errors);
        assertEquals(s.all(), back.all());
        assertEquals(new Triage(Status.IN_PROGRESS, "asked the client\nsecond line"),
                back.host("a.example.com").orElseThrow().triage());
        assertEquals(new Triage(Status.IGNORED, ""), back.host("b.example.com").orElseThrow().triage());
    }

    @Test
    void aNewRowWithoutANoteWritesNothing() {
        String json = ResultsJson.write(store());
        JsonObject c = host(json, "c.example.com");
        assertFalse(c.has("triage"));
        assertFalse(c.has("note"));
        JsonObject b = host(json, "b.example.com");
        assertEquals("IGNORED", b.get("triage").getAsString());
        assertFalse(b.has("note"));
        JsonObject a = host(json, "a.example.com");
        assertEquals("IN_PROGRESS", a.get("triage").getAsString());
    }

    @Test
    void rowsWithoutTriageLoadAsNewWithNoNote() {
        // A row as 0.1, 0.2 and 0.3 without triage wrote it.
        String json = "{\"v\":3,\"texts\":[],\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\","
                + "\"status\":\"CLEAN\",\"stealer\":0,\"work\":0,\"personal\":0,\"db_records\":0,\"findings\":[],\"sources\":[]}]}";
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        assertEquals(List.of(), errors);
        assertEquals(Triage.NONE, s.host("a.example.com").orElseThrow().triage());
        String v2 = "{\"v\":2,\"texts\":[],\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\","
                + "\"status\":\"CLEAN\",\"stealer\":0,\"work\":0,\"personal\":0,\"db_records\":0,\"findings\":[],\"sources\":[]}]}";
        assertEquals(Triage.NONE, ResultsJson.read(v2, errors::add).host("a.example.com").orElseThrow().triage());
        assertEquals(List.of(), errors);
    }

    @Test
    void anUnknownStatusIsNewAndALongNoteIsCut() {
        String json = "{\"v\":3,\"texts\":[],\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\","
                + "\"status\":\"FOUND\",\"triage\":\"POSTPONED\",\"note\":\"" + "n".repeat(900) + "\"},"
                + "{\"host\":\"b.example.com\",\"domain\":\"example.com\",\"status\":\"FOUND\",\"triage\":7,\"note\":[1]}]}";
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        Triage a = s.host("a.example.com").orElseThrow().triage();
        assertEquals(Status.NEW, a.status());
        assertEquals(500, a.note().length());
        assertTrue(s.host("b.example.com").isPresent(), "a row with a damaged triage is not lost: " + errors);
        assertEquals(Triage.NONE, s.host("b.example.com").orElseThrow().triage());
    }

    @Test
    void aBlockWithTriageStillLoadsInTheReaderOfRowsWithoutIt() {
        String json = ResultsJson.write(store());
        OlderBlock older = Json.GSON.fromJson(json, OlderBlock.class);
        assertEquals(3, older.hosts().size());
        assertEquals(3, older.v());
        assertEquals("a.example.com", older.hosts().get(0).host());
    }
}
