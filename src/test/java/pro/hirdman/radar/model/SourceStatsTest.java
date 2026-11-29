package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.model.SourceStats.Top;

class SourceStatsTest {

    static HostResult row(String host, BreachSource... sources) {
        return new HostResult(host, "example.com", HostStatus.CHECKED, 1, 0, 0, 0, List.of(), Instant.parse("2026-11-01T10:00:00Z"),
                List.of(sources));
    }

    @Test
    void sourcesAreGroupedByNameAndDate() {
        List<Top> top = SourceStats.top(List.of(
                row("a.example.com", new BreachSource("Stealer Logs", "2024-03", 12), new BreachSource("Forum Dump", "2019", 1)),
                row("b.example.com", new BreachSource("Stealer Logs", "2024-03", 5)),
                row("c.example.com", new BreachSource("Stealer Logs", "2022", 2))), 10);
        assertEquals(List.of(new Top("Stealer Logs", "2024-03", 2, 17), new Top("Stealer Logs", "2022", 1, 2),
                new Top("Forum Dump", "2019", 1, 1)), top);
    }

    @Test
    void theMostHostsComeFirstThenTheMostRecords() {
        List<Top> top = SourceStats.top(List.of(
                row("a.example.com", new BreachSource("A", null, 100), new BreachSource("B", null, 1)),
                row("b.example.com", new BreachSource("B", null, 1)),
                row("c.example.com", new BreachSource("C", null, 50))), 10);
        assertEquals(List.of("B", "A", "C"), top.stream().map(Top::name).toList());
    }

    @Test
    void onlyTheTopTenAreKept() {
        List<BreachSource> many = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            many.add(new BreachSource("S" + i, null, i + 1));
        }
        List<HostResult> rows = new ArrayList<>();
        for (int h = 0; h < 3; h++) {
            rows.add(row("h" + h + ".example.com", many.toArray(new BreachSource[0])));
            rows.add(row("g" + h + ".example.com", new BreachSource("Extra" + h, null, 1)));
        }
        assertEquals(10, SourceStats.top(rows).size());
    }

    @Test
    void rowsWithoutSourcesGiveNothing() {
        assertEquals(List.of(), SourceStats.top(List.of(row("a.example.com")), 10));
    }

    @Test
    void theLineNamesTheSourcesWithDatesAndTheCaveat() {
        List<Top> top = List.of(new Top("Stealer Logs", "2024-03", 2, 17), new Top("Forum Dump", null, 1, 1));
        String line = SourceStats.line(top);
        assertTrue(line.startsWith("Top sources: Stealer Logs (2024-03): 2 hosts, 17 records; Forum Dump: 1 host, 1 record."), line);
        assertTrue(line.contains("One record may count for several hosts"), line);
        assertEquals("", SourceStats.line(List.of()));
    }
}
