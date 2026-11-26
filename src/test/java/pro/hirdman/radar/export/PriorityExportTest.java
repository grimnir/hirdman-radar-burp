package pro.hirdman.radar.export;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;

/** The server's priority of a subdomain is in the JSON export, and an import brings it back. */
class PriorityExportTest {

    static final Instant NOW = Instant.parse("2026-11-17T21:30:00Z");

    final HostResult found = new HostResult("vpn.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null)
            .withPriority(3);
    final HostResult checked = new HostResult("blog.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), NOW)
            .withPriority(0);
    final HostResult none = new HostResult("x.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), NOW);

    String json() {
        return ResultsExport.json("example.com", List.of(found, checked, none), h -> true, null, "0.3.0", NOW);
    }

    @Test
    void theExportCarriesThePriorityWhereTheServerGaveOne() {
        JsonObject o = JsonParser.parseString(json()).getAsJsonObject();
        assertEquals(3, o.getAsJsonArray("hosts").get(0).getAsJsonObject().get("priority").getAsInt());
        assertEquals(0, o.getAsJsonArray("hosts").get(1).getAsJsonObject().get("priority").getAsInt());
        assertNull(o.getAsJsonArray("hosts").get(2).getAsJsonObject().get("priority"));
    }

    @Test
    void theImportBringsItBack() throws ResultsImport.Refused {
        List<HostResult> rows = ResultsImport.parse(json(), NOW).rows();
        assertEquals(3, rows.get(0).priority());
        assertEquals(0, rows.get(1).priority());
        assertNull(rows.get(2).priority());
    }

    @Test
    void aPriorityThatIsNotAScoreIsRefused() {
        for (String bad : List.of("\"priority\": 7", "\"priority\": \"high\"", "\"priority\": -1", "\"priority\": 1.5")) {
            String edited = json().replaceFirst("\"priority\": 3", bad);
            assertThrows(ResultsImport.Refused.class, () -> ResultsImport.parse(edited, NOW), bad);
        }
    }

    @Test
    void aNewerFileWithAPriorityThisVersionDoesNotKnowKeepsTheRow() throws ResultsImport.Refused {
        String newer = json().replace("\"schema\": 2", "\"schema\": 3").replaceFirst("\"priority\": 3", "\"priority\": 7");
        ResultsImport.Imported in = ResultsImport.parse(newer, NOW);
        assertEquals(3, in.rows().size());
        assertNull(in.rows().get(0).priority());
        assertEquals(1, in.skipped());
        assertEquals(0, in.rows().get(1).priority());
        // The same value in a file of schema 2 is still refused.
        String same = json().replaceFirst("\"priority\": 3", "\"priority\": 7");
        assertThrows(ResultsImport.Refused.class, () -> ResultsImport.parse(same, NOW));
    }

    @Test
    void theImportReadsTheDomainCard() throws ResultsImport.Refused {
        pro.hirdman.radar.model.DomainCard card = new pro.hirdman.radar.model.DomainCard(120L, 45L, "high", 612, 400);
        String withCard = ResultsExport.json("example.com", List.of(found), h -> true, null, "0.3.0", NOW, card);
        ResultsImport.Imported in = ResultsImport.parse(withCard, NOW);
        assertEquals(card, in.card());
        assertEquals("example.com", in.domain());
        String odd = withCard.replace("\"emails\": 120", "\"emails\": \"many\"");
        assertEquals(new pro.hirdman.radar.model.DomainCard(null, 45L, "high", 612, 400), ResultsImport.parse(odd, NOW).card());
        assertNull(ResultsImport.parse(json(), NOW).card());
    }
}
