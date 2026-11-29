package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;

/** The server's word on how important a subdomain is, kept on its row. */
class PriorityTest {

    static final Instant T1 = ResultStoreTest.T1;

    @Test
    void foundHostsKeepThePriorityTheServerGaveAndAnOlderServerGivesNone() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("vpn.example.com", "blog.example.com", "x.example.com"),
                Map.of("vpn.example.com", 3, "blog.example.com", 0));
        assertEquals(3, s.host("vpn.example.com").orElseThrow().priority());
        assertEquals(0, s.host("blog.example.com").orElseThrow().priority());
        assertNull(s.host("x.example.com").orElseThrow().priority());
        assertEquals("Remote access", s.host("vpn.example.com").orElseThrow().typeLabel());
        assertEquals("Other", s.host("blog.example.com").orElseThrow().typeLabel());
        assertEquals("", s.host("x.example.com").orElseThrow().typeLabel());
    }

    @Test
    void theLabelsAreTheFourTypes() {
        HostResult r = new HostResult("a.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null);
        assertEquals(List.of("Other", "API/dev", "Business systems", "Remote access"),
                List.of(0, 1, 2, 3).stream().map(p -> r.withPriority(p).typeLabel()).toList());
        assertNull(r.withPriority(7).priority(), "a priority the contract does not have is none");
        assertNull(r.withPriority(-1).priority());
    }

    @Test
    void aRowThatExistsGetsTheNewPriorityAndKeepsItsCheck() {
        ResultStore s = new ResultStore();
        s.apply("example.com", new Check(false, "vpn.example.com", 0, 0, 0, 0, 2, true,
                List.of(ResultStoreTest.finding("stealer_logs", "high"))), T1);
        AtomicInteger changes = new AtomicInteger();
        List<List<String>> announced = new ArrayList<>();
        s.addListener(changes::incrementAndGet);
        s.addFoundListener(announced::add);
        s.found("example.com", List.of("vpn.example.com"), Map.of("vpn.example.com", 3));
        HostResult r = s.host("vpn.example.com").orElseThrow();
        assertEquals(3, r.priority());
        assertEquals(HostStatus.CHECKED, r.status());
        assertEquals(2, r.stealer());
        assertEquals(1, changes.get());
        assertTrue(announced.isEmpty(), "no new host");
        s.found("example.com", List.of("vpn.example.com"), Map.of("vpn.example.com", 3));
        assertEquals(1, changes.get(), "the same priority is no change");
        s.found("example.com", List.of("vpn.example.com"), Map.of());
        assertEquals(3, s.host("vpn.example.com").orElseThrow().priority(), "no word from the server keeps the old one");
    }

    @Test
    void aCheckKeepsThePriorityOfItsRow() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("vpn.example.com"), Map.of("vpn.example.com", 3));
        HostResult r = s.apply("example.com", new Check(false, "vpn.example.com", 0, 0, 0, 0, 0, true, List.of()), T1).orElseThrow();
        assertEquals(3, r.priority());
        HostResult failed = s.apply("example.com", new Check(false, "vpn.example.com", 0, 0, 0, 0, 0, false, List.of()), T1)
                .orElseThrow();
        assertEquals(3, failed.priority());
    }

    @Test
    void thePriorityIsSavedInTheProjectBlockAndOldRowsLoadWithoutIt() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("vpn.example.com", "x.example.com"), Map.of("vpn.example.com", 3));
        s.apply("example.com", new Check(false, "mail.example.com", 0, 0, 0, 0, 0, true, List.of()), T1);
        s.found("example.com", List.of("mail.example.com"), Map.of("mail.example.com", 2));
        String json = ResultsJson.write(s);
        assertEquals(2, json.split("\"priority\"", -1).length - 1, json);
        List<String> errors = new ArrayList<>();
        ResultStore back = ResultsJson.read(json, errors::add);
        assertEquals(List.of(), errors);
        assertEquals(3, back.host("vpn.example.com").orElseThrow().priority());
        assertNull(back.host("x.example.com").orElseThrow().priority());
        assertEquals(2, back.host("mail.example.com").orElseThrow().priority());
        assertEquals(s.all(), back.all());
    }

    @Test
    void aSavedPriorityOutOfRangeLoadsAsNone() {
        String json = "{\"v\":3,\"header\":{},\"texts\":[],\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\","
                + "\"status\":\"FOUND\",\"priority\":9,\"findings\":[],\"sources\":[]}]}";
        ResultStore s = ResultsJson.read(json, e -> {
        });
        assertNull(s.host("a.example.com").orElseThrow().priority());
    }
}
