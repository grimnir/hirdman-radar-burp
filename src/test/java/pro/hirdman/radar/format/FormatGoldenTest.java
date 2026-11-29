package pro.hirdman.radar.format;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import burp.api.montoya.persistence.PersistedObject;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.burp.Fakes;
import pro.hirdman.radar.burp.ProjectStore;
import pro.hirdman.radar.export.ResultsImport;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.ResultsJson;
import pro.hirdman.radar.model.Triage;

/**
 * The golden files pin the exact bytes of the project block and the exports, so a renamed field or a changed column shows as
 * a diff of a file in review. After an intended format change, run ./gradlew updateGoldens and commit the files with it.
 */
class FormatGoldenTest {

    /** The header 0.2.0 wrote, copied from v0.2.0; the CSV keeps its columns and order, new ones only at the end. */
    static final String CSV_HEADER_020 = "host,domain,status,risk,scope,stealer,work_accounts,personal_accounts,db_records,"
            + "latest_breach,checked_at,breach_sources,findings,login_page,change";

    static List<HostResult> sorted(List<HostResult> rows) {
        List<HostResult> copy = new ArrayList<>(rows);
        copy.sort(Comparator.comparing(HostResult::host));
        return copy;
    }

    @Test
    void projectBlockIsWrittenAsTheGolden() {
        assertEquals(Goldens.read("project-0.3.json"), FormatSample.project());
    }

    @Test
    void projectBlockGoldenReadsIntoTheSampleRows() {
        List<String> errors = new ArrayList<>();
        ResultStore store = ResultsJson.read(Goldens.read("project-0.3.json"), errors::add);
        assertEquals(List.of(), errors);
        assertEquals(sorted(FormatSample.rows()), sorted(store.all()));
        assertEquals(FormatSample.CARD, store.card("example.com").orElseThrow());
        assertEquals(FormatSample.HISTORY, store.history("example.com"));
    }

    @Test
    void projectBlockOf02IsMovedIntoTheSampleRows() {
        // project-0.2.json was derived by hand to the 0.2.0 ResultsJson shape (format 2, no header), not produced by a 0.2.0 run.
        String old = Goldens.read("project-0.2.json");
        assertTrue(old.startsWith("{\"v\":2,"), old);
        Map<String, String> strings = new TreeMap<>();
        PersistedObject data = Fakes.fake(PersistedObject.class, (m, a) -> switch (m) {
            case "getString" -> strings.get((String) a[0]);
            case "stringKeys" -> Set.copyOf(strings.keySet());
            case "setString" -> {
                strings.put((String) a[0], (String) a[1]);
                yield null;
            }
            case "deleteString" -> {
                strings.remove((String) a[0]);
                yield null;
            }
            default -> Fakes.DEFAULT;
        });
        strings.put("hirdman.radar.domain.example.com", old);
        List<String> errors = new ArrayList<>();
        ProjectStore project = new ProjectStore(data, errors::add, (m, e) -> errors.add(m), pro.hirdman.radar.jobs.TestJobs.timer());
        ResultStore store = project.load();
        assertEquals(List.of(), errors);
        assertEquals(sorted(FormatSample.rowsOf02()), sorted(store.all()));
        // The move wrote the block of 0.3 and dropped the key of 0.2.
        assertEquals(Set.of("hirdman.radar.v3.domain.example.com"), strings.keySet());
        assertEquals(ResultsJson.write(store.domain("example.com")), strings.get("hirdman.radar.v3.domain.example.com"));
        assertTrue(store.card("example.com").isEmpty(), "0.2 saved no card");
        assertTrue(store.history("example.com").isEmpty(), "0.2 saved no history");
    }

    @Test
    void jsonExportIsWrittenAsTheGolden() {
        assertEquals(Goldens.read("export-0.3.json"), FormatSample.json());
    }

    @Test
    void jsonExportGoldenImportsIntoTheSampleRows() throws ResultsImport.Refused {
        ResultsImport.Imported in = ResultsImport.parse(Goldens.read("export-0.3.json"), FormatSample.NOW);
        assertEquals(List.of(), in.notes());
        assertEquals(0, in.skipped());
        // The export carries counts and finding names, not the texts of the issues or whether a result was replayed. It
        // writes the triage, but an import does not take it in: the project's own triage is the reviewer's.
        Function<HostResult, HostResult> asExported = r -> new HostResult(r.host(), r.domain(), r.status(), r.stealer(),
                r.work(), r.personal(), r.dbRecords(),
                r.findings().stream().map(f -> new Finding(f.kind(), f.severity(), f.confidence(), f.name(), null, null, null))
                        .toList(),
                r.checkedAt(), r.sources(), r.login(), false, r.previous(), r.wholeDomain(), r.priority(), Triage.NONE);
        assertEquals(FormatSample.rows().stream().map(asExported).toList(), in.rows());
    }

    @Test
    void csvExportIsWrittenAsTheGolden() {
        assertEquals(Goldens.read("export-0.3.csv"), FormatSample.csv());
    }

    @Test
    void csvGoldenKeepsTheHeaderOf020() {
        String header = Goldens.read("export-0.3.csv").lines().findFirst().orElse("");
        assertTrue(header.startsWith(CSV_HEADER_020), header);
    }

    @Test
    void goldensHoldOnlyExampleHosts() {
        java.util.regex.Pattern named = java.util.regex.Pattern.compile("\"(?:host|domain)\"\\s*:\\s*\"([^\"]*)\"");
        for (String name : List.of("project-0.3.json", "project-0.2.json", "export-0.3.json", "export-0.3.csv")) {
            String text = Goldens.read(name);
            List<String> names = new ArrayList<>();
            if (name.endsWith(".csv")) {
                text.lines().skip(1).forEach(l -> {
                    String[] c = l.split(",", 3);
                    names.add(c[0]);
                    names.add(c[1]);
                });
            } else {
                named.matcher(text).results().forEach(m -> names.add(m.group(1)));
            }
            assertFalse(names.isEmpty(), name);
            for (String n : names) {
                assertTrue(n.equals("example.com") || n.endsWith(".example.com"), name + ": " + n);
            }
            assertFalse(text.contains("@"), name);
            assertFalse(text.matches("(?s).*https?://(?!scan\\.example\\.com).*"), name);
        }
    }
}
