package pro.hirdman.radar.export;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostResult.Previous;
import pro.hirdman.radar.model.HostStatus;

/** The root of a domain scan counts DB records for the whole domain, and the reports and the export say so. */
class WholeDomainExportTest {

    static final Instant NOW = Instant.parse("2026-11-17T21:30:00Z");
    static final Finding F = new Finding("breached_db_records", "low", "tentative", "N", "", "", "");

    final HostResult root = new HostResult("example.com", "example.com", HostStatus.CHECKED, 0, 0, 0, 11850, List.of(F), NOW,
            List.of(), null, false, new Previous(0, 0, 0, 150, NOW.minusSeconds(60), false), true);
    final HostResult host = new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, 0, 0, 0, 7, List.of(F), NOW);

    @Test
    void theMarkdownMarksTheRootAndExplainsIt() {
        String md = ResultsSummary.markdown("example.com", List.of(root, host), null, NOW);
        assertTrue(md.contains("| example.com | Low | 0 | 0 | 0 | 11850 (whole domain) |  |\n"), md);
        assertTrue(md.contains("| vpn.example.com | Low | 0 | 0 | 0 | 7 |  |\n"), md);
        assertTrue(md.contains(ResultsSummary.WHOLE_DOMAIN), md);
    }

    @Test
    void theMarkdownKeepsItsTextWithoutAWholeDomainRow() {
        String md = ResultsSummary.markdown("example.com", List.of(host), null, NOW);
        assertFalse(md.contains("whole domain"), md);
    }

    @Test
    void aWholeDomainRootGivesNoDbRecordsChangeInTheReport() {
        String md = ResultsSummary.markdown("example.com", List.of(root, host), null, NOW);
        assertFalse(md.contains("DB records -"), md);
        assertTrue(md.contains("Since the previous check: no changes in the counts."), md);
    }

    @Test
    void theExportCarriesTheMarkOnlyWhereItIsSet() {
        JsonObject o = JsonParser.parseString(ResultsExport.json("example.com", List.of(root, host), h -> true, null, "0.3.0", NOW))
                .getAsJsonObject();
        JsonObject r = o.getAsJsonArray("hosts").get(0).getAsJsonObject();
        JsonObject h = o.getAsJsonArray("hosts").get(1).getAsJsonObject();
        assertTrue(r.get("db_whole_domain").getAsBoolean());
        assertNull(h.get("db_whole_domain"));
        assertNull(r.getAsJsonObject("previous").get("db_whole_domain"));
    }

    @Test
    void theMarkComesBackThroughAnImport() throws ResultsImport.Refused {
        HostResult withWholePrevious = root.withPrevious(new Previous(0, 0, 0, 150, NOW.minusSeconds(60), true));
        String json = ResultsExport.json("example.com", List.of(withWholePrevious, host), h -> true, null, "0.3.0", NOW);
        ResultsImport.Imported in = ResultsImport.parse(json, NOW);
        assertEquals(List.of(), in.notes());
        assertTrue(in.rows().get(0).wholeDomain());
        assertTrue(in.rows().get(0).previous().wholeDomain());
        assertFalse(in.rows().get(1).wholeDomain());
    }

    @Test
    void aFileFromBefore030StillImportsAsHostCounts() throws ResultsImport.Refused {
        String json = ResultsExport.json("example.com", List.of(host), h -> true, null, "0.3.0", NOW);
        assertFalse(ResultsImport.parse(json, NOW).rows().get(0).wholeDomain());
    }

    @Test
    void aMarkThatIsNotTrueOrFalseIsRefused() {
        String json = ResultsExport.json("example.com", List.of(root), h -> true, null, "0.3.0", NOW)
                .replace("\"db_whole_domain\": true", "\"db_whole_domain\": \"yes\"");
        assertThrows(ResultsImport.Refused.class, () -> ResultsImport.parse(json, NOW));
    }

    @Test
    void theExportCarriesTheDomainCardWithOnlyThePartsThatExist() {
        JsonObject full = JsonParser.parseString(ResultsExport.json("example.com", List.of(host), h -> true, null, "0.3.0", NOW,
                new pro.hirdman.radar.model.DomainCard(120L, 45L, "high", 612, 400))).getAsJsonObject();
        JsonObject c = full.getAsJsonObject("domain_card");
        assertEquals(120, c.get("emails").getAsInt());
        assertEquals(45, c.get("urls").getAsInt());
        assertEquals("high", c.get("risk").getAsString());
        assertEquals(612, c.get("subdomains_found").getAsInt());
        assertEquals(400, c.get("subdomains_checked").getAsInt());
        JsonObject part = JsonParser.parseString(ResultsExport.json("example.com", List.of(host), h -> true, null, "0.3.0", NOW,
                new pro.hirdman.radar.model.DomainCard(null, null, null, 12, 12))).getAsJsonObject();
        assertEquals(java.util.Set.of("subdomains_found", "subdomains_checked"), part.getAsJsonObject("domain_card").keySet());
        assertNull(JsonParser.parseString(ResultsExport.json("example.com", List.of(host), h -> true, null, "0.3.0", NOW))
                .getAsJsonObject().get("domain_card"));
    }

    @Test
    void anImportOfAnExportWithACardStillWorks() throws ResultsImport.Refused {
        String json = ResultsExport.json("example.com", List.of(host), h -> true, null, "0.3.0", NOW,
                new pro.hirdman.radar.model.DomainCard(120L, 45L, "high", 612, 400));
        ResultsImport.Imported in = ResultsImport.parse(json, NOW);
        assertEquals(List.of(), in.notes());
        assertEquals(1, in.rows().size());
    }
}
