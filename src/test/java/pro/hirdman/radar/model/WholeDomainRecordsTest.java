package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.model.HostResult.Previous;

/** The root of a domain scan counts DB records for the whole domain; a host check counts the host alone. */
class WholeDomainRecordsTest {

    static final Instant T1 = ResultStoreTest.T1;
    static final Instant T2 = ResultStoreTest.T2;

    static Check root(long db) {
        return new Check(true, "example.com", 0, 0, db, 0, 0, true, List.of(ResultStoreTest.finding("breached_db_records", "low")));
    }

    static Check hostCheck(long db) {
        return new Check(false, "example.com", 0, 0, db, 0, 0, true, List.of(ResultStoreTest.finding("breached_db_records", "low")));
    }

    @Test
    void theRootOfADomainScanIsMarkedAndAHostCheckIsNot() {
        ResultStore s = new ResultStore();
        assertTrue(s.apply("example.com", root(12000), T1).orElseThrow().wholeDomain());
        s.apply("example.com", new Check(false, "a.example.com", 0, 0, 5, 0, 0, true, List.of()), T1);
        assertFalse(s.host("a.example.com").orElseThrow().wholeDomain());
        assertFalse(s.apply("example.com", hostCheck(150), T2).orElseThrow().wholeDomain());
    }

    @Test
    void differentCountingMethodsGiveNoDbRecordsChange() {
        ResultStore s = new ResultStore();
        s.apply("example.com", root(12000), T1);
        HostResult again = s.apply("example.com", hostCheck(150), T2).orElseThrow();
        assertEquals("", again.changeText());
        assertFalse(again.newSinceLastCheck());
        HostResult back = s.apply("example.com", root(13000), Instant.parse("2026-11-17T12:00:00Z")).orElseThrow();
        assertEquals("", back.changeText(), "host alone before, domain now: not comparable either");
        assertFalse(back.newSinceLastCheck());
    }

    @Test
    void sameMethodStillShowsTheChange() {
        ResultStore s = new ResultStore();
        s.apply("example.com", root(12000), T1);
        HostResult again = s.apply("example.com", root(11000), T2).orElseThrow();
        assertEquals("DB records -1000", again.changeText());
        s.apply("example.com", hostCheck(10), T1.plusSeconds(1));
        HostResult up = s.apply("example.com", hostCheck(30), T2.plusSeconds(1)).orElseThrow();
        assertEquals("DB records +20", up.changeText());
        assertTrue(up.newSinceLastCheck());
    }

    @Test
    void otherCountsStillCompareAcrossMethods() {
        ResultStore s = new ResultStore();
        s.apply("example.com", new Check(true, "example.com", 0, 0, 12000, 0, 3, true,
                List.of(ResultStoreTest.finding("stealer_logs", "high"))), T1);
        HostResult again = s.apply("example.com", new Check(false, "example.com", 0, 0, 150, 0, 7, true,
                List.of(ResultStoreTest.finding("stealer_logs", "high"))), T2).orElseThrow();
        assertEquals("Infostealer +4", again.changeText());
    }

    @Test
    void theMarkSurvivesTheProjectBlockAndIsWrittenOnlyWhenSet() {
        ResultStore s = new ResultStore();
        s.apply("example.com", root(12000), T1);
        s.apply("example.com", new Check(false, "a.example.com", 0, 0, 5, 0, 0, true, List.of()), T1);
        String json = ResultsJson.write(s);
        assertEquals(1, json.split("\"whole_domain\"", -1).length - 1, json);
        List<String> errors = new ArrayList<>();
        ResultStore back = ResultsJson.read(json, errors::add);
        assertEquals(List.of(), errors);
        assertTrue(back.host("example.com").orElseThrow().wholeDomain());
        assertFalse(back.host("a.example.com").orElseThrow().wholeDomain());
        // The comparison basis survives too.
        s.apply("example.com", hostCheck(150), T2);
        ResultStore again = ResultsJson.read(ResultsJson.write(s), errors::add);
        assertEquals("", again.host("example.com").orElseThrow().changeText());
    }

    @Test
    void rowsSavedWithoutTheFieldLoadAsHostCounts() {
        String old = "{\"v\":3,\"header\":{},\"texts\":[],\"hosts\":[{\"host\":\"example.com\",\"domain\":\"example.com\","
                + "\"status\":\"CLEAN\",\"stealer\":0,\"work\":0,\"personal\":0,\"db_records\":0,\"findings\":[],"
                + "\"sources\":[]}]}";
        ResultStore s = ResultsJson.read(old, e -> {
        });
        assertFalse(s.host("example.com").orElseThrow().wholeDomain());
    }

    @Test
    void aPreviousWithoutTheMethodIsHostCounts() {
        assertFalse(new Previous(1, 2, 3, 4, T1).wholeDomain());
    }

    @Test
    void aWholeDomainFlagOfAnotherShapeLoadsAsFalseAndKeepsTheRow() {
        for (String bad : List.of("\"yes\"", "1", "[true]", "{\"a\":1}", "null")) {
            String json = "{\"v\":3,\"header\":{},\"texts\":[],\"hosts\":[{\"host\":\"example.com\",\"domain\":\"example.com\","
                    + "\"status\":\"CLEAN\",\"whole_domain\":" + bad + ",\"previous\":{\"checked_at\":\"2026-11-10T08:00:00Z\","
                    + "\"whole_domain\":" + bad + "}}]}";
            List<String> errors = new ArrayList<>();
            HostResult r = ResultsJson.read(json, errors::add).host("example.com").orElseThrow();
            assertFalse(r.wholeDomain(), bad);
            assertFalse(r.previous().wholeDomain(), bad);
            assertEquals(List.of(), errors, bad);
        }
    }
}
