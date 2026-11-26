package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.DbStats;
import pro.hirdman.radar.api.ServerEvent.Done;
import pro.hirdman.radar.api.ServerEvent.SubdomainLimit;

/** The card of a domain scan: databases, risk, subdomains found and checked; each part optional. */
class DomainCardTest {

    static final DbStats DB = new DbStats("example.com", 120L, 45L, 165L, "high");

    @Test
    void theLineIsTheCardInOneSentenceEach() {
        DomainCard c = DomainCard.of(DB, new Done(400, 0), new SubdomainLimit(400, 612));
        assertEquals("example.com: 120 emails and 45 URLs in breached databases, risk High. 612 subdomains found, 400 checked.",
                c.line("example.com"));
    }

    @Test
    void withoutALimitFoundIsTheCheckedCount() {
        assertEquals("example.com: 120 emails and 45 URLs in breached databases, risk High. 12 subdomains found, 12 checked.",
                DomainCard.of(DB, new Done(12, 0), null).line("example.com"));
    }

    @Test
    void partsTheServerDidNotSendAreLeftOut() {
        assertEquals("example.com: 12 subdomains found, 12 checked.", DomainCard.of(null, new Done(12, 0), null).line("example.com"));
        assertEquals("example.com: 120 emails and 45 URLs in breached databases, risk High.",
                DomainCard.of(DB, null, null).line("example.com"));
        assertEquals("example.com: 1 email in breached databases.",
                DomainCard.of(new DbStats(null, 1L, null, null, null), null, null).line("example.com"));
        assertEquals("example.com: 1 URL in breached databases, risk Low.",
                DomainCard.of(new DbStats(null, null, 1L, null, "low"), null, null).line("example.com"));
        assertEquals("example.com: Breached databases: risk High.",
                DomainCard.of(new DbStats(null, null, null, null, "high"), null, null).line("example.com"));
        assertEquals("example.com: 1 subdomain found, 1 checked.", DomainCard.of(null, new Done(1, 0), null).line("example.com"));
        assertEquals("example.com: 400 subdomains checked.", new DomainCard(null, null, null, null, 400).line("example.com"));
        assertEquals("example.com: 612 subdomains found.", new DomainCard(null, null, null, 612, null).line("example.com"));
    }

    @Test
    void nothingSentMakesAnEmptyCard() {
        DomainCard c = DomainCard.of(new DbStats(null, null, null, null, null), new Done(0, 0), null);
        assertTrue(c.isEmpty());
        assertEquals("", c.line("example.com"));
    }

    @Test
    void oddNumbersAreHeldToSenseAndTheRiskWordIsShort() {
        DomainCard c = new DomainCard(-5L, -1L, "x".repeat(99), -3, 7);
        assertEquals(0L, c.emails());
        assertEquals(0L, c.urls());
        assertEquals(20, c.risk().length());
        assertEquals(7, c.found(), "found is never less than checked");
        assertFalse(c.isEmpty());
    }

    @Test
    void theStoreKeepsOneCardPerDomainAndTellsListenersOnlyOfAChange() {
        ResultStore s = new ResultStore();
        s.apply("example.com", new Check(true, "example.com", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        AtomicInteger changes = new AtomicInteger();
        s.addListener(changes::incrementAndGet);
        DomainCard c = DomainCard.of(DB, new Done(400, 0), new SubdomainLimit(400, 612));
        s.card("example.com", c);
        s.card("EXAMPLE.com", c);
        assertEquals(1, changes.get());
        assertEquals(c, s.card("example.com").orElseThrow());
        s.card("example.com", new DomainCard(null, null, null, null, null));
        assertEquals(c, s.card("example.com").orElseThrow(), "a card that says nothing keeps the old one");
        s.remove(List.of("example.com"));
        assertTrue(s.card("example.com").isEmpty(), "no rows left: no card");
    }

    @Test
    void theCardIsSavedWithItsDomainInTheHeaderAndLoadsBack() {
        ResultStore s = new ResultStore();
        s.apply("example.com", new Check(true, "example.com", 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        DomainCard c = DomainCard.of(DB, new Done(400, 0), new SubdomainLimit(400, 612));
        String json = ResultsJson.write(s.domain("example.com"), c);
        assertTrue(json.contains("\"header\":{\"domain\":\"example.com\",\"card\":{\"emails\":120,\"urls\":45,\"risk\":\"high\","
                + "\"found\":612,\"checked\":400}}"), json);
        List<String> errors = new ArrayList<>();
        ResultStore back = ResultsJson.read(json, errors::add);
        assertEquals(List.of(), errors);
        assertEquals(c, back.card("example.com").orElseThrow());
        assertTrue(ResultsJson.write(s.domain("example.com"), null).contains("\"header\":{}"));
    }

    @Test
    void aCardWithOddSavedValuesLoadsWhatItCanAndTheRowsLoadAnyway() {
        String json = "{\"v\":3,\"header\":{\"domain\":\"example.com\",\"card\":{\"emails\":\"many\",\"urls\":-4,\"risk\":7,"
                + "\"found\":1e3,\"checked\":9,\"more\":[1,2]},\"history\":[1]},\"texts\":[],\"hosts\":[{\"host\":\"example.com\","
                + "\"domain\":\"example.com\",\"status\":\"CLEAN\"}]}";
        List<String> errors = new ArrayList<>();
        ResultStore s = ResultsJson.read(json, errors::add);
        assertEquals(List.of(), errors);
        assertEquals(new DomainCard(null, null, null, null, 9), s.card("example.com").orElseThrow());
        assertEquals(1, s.all().size());
    }

    @Test
    void aHeaderWithoutADomainOrOfAnotherShapeGivesNoCard() {
        for (String header : List.of("{\"card\":{\"emails\":5}}", "{\"domain\":\"example.com\",\"card\":5}",
                "{\"domain\":\"bad host\",\"card\":{\"emails\":5}}", "{\"domain\":\"example.com\",\"card\":{}}", "[]", "7")) {
            String json = "{\"v\":3,\"header\":" + header + ",\"hosts\":[{\"host\":\"example.com\",\"domain\":\"example.com\","
                    + "\"status\":\"CLEAN\"}]}";
            ResultStore s = ResultsJson.read(json, e -> {
            });
            assertTrue(s.card("example.com").isEmpty(), header);
            assertEquals(1, s.all().size(), header);
        }
    }

    @Test
    void hostsTheAccountCheckCouldNotReachAreNotCounted() {
        DomainCard c = DomainCard.of(null, new Done(400, 150), new SubdomainLimit(400, 612));
        assertEquals("example.com: 612 subdomains found, 250 checked.", c.line("example.com"));
        assertEquals("example.com: 12 subdomains found, 0 checked.", DomainCard.of(null, new Done(12, 99), null).line("example.com"));
        assertEquals("example.com: 12 subdomains found, 9 checked.", DomainCard.of(null, new Done(12, 3), null).line("example.com"));
    }
}
