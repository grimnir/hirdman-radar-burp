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
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.burp.Fakes;
import pro.hirdman.radar.burp.ProjectStore;
import pro.hirdman.radar.export.ResultsImport;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostResult.Previous;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;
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

    /** A Burp project that holds {@code key} with the text of the golden file {@code name}. */
    static ResultStore loadProject(String key, String name, List<String> errors) {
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
        strings.put(key, Goldens.read(name));
        return new ProjectStore(data, errors::add, (m, e) -> errors.add(m), pro.hirdman.radar.jobs.TestJobs.timer()).load();
    }

    static final java.time.Instant WRITTEN_CHECKED = java.time.Instant.parse("2026-11-18T09:30:00Z");
    static final java.time.Instant WRITTEN_EARLIER = java.time.Instant.parse("2026-11-10T08:00:00Z");

    static Finding written(String kind, String name, String severity, String detail) {
        return new Finding(kind, severity, "firm", name, detail, "<p>Infostealer logs hold sign-ins of this host.</p>",
                "<p>Reset the passwords and end the sessions.</p>", null);
    }

    /**
     * The rows of the check that v0.1.0 and v0.2.0 saved and exported in the *-0.1.0.json and *-0.2.0.json files: written by
     * those builds from one synthetic check, not by hand. {@code of020} adds what 0.2.0 kept: an earlier check of three hosts
     * and a saved result of the server for vpn.
     */
    static List<HostResult> writtenRows(boolean of020) {
        return List.of(
                new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, 12, 3, 1, 40,
                        List.of(written("stealer", "Infostealer records linked to host", "high", "<p>Found <b>12</b> records.</p>"),
                                written("work", "Work accounts found in breaches", "high", "<p>Found <b>3</b> accounts.</p>")),
                        WRITTEN_CHECKED, List.of(new BreachSource("Stealer Logs", "2024-03", 12),
                                new BreachSource("Collection One", null, 3), new BreachSource("Forum Dump", "2019", 1)),
                        new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"), of020,
                        of020 ? new Previous(10, 3, 2, 35, WRITTEN_EARLIER) : null),
                new HostResult("www.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), WRITTEN_CHECKED,
                        List.of(), new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/login"), false,
                        of020 ? new Previous(0, 0, 0, 0, WRITTEN_EARLIER) : null),
                new HostResult("mail.example.com", "example.com", HostStatus.CHECKED, 0, 0, 4, 9,
                        List.of(written("host", "Credentials for host found in breaches", "medium", "<p>Found <b>4</b> logins.</p>")),
                        WRITTEN_CHECKED, List.of(new BreachSource("Stealer Logs", "2023-11-02", 4)), null, false,
                        of020 ? Previous.FIRST : null),
                new HostResult("old.example.com", "example.com", HostStatus.NOT_CHECKED, 0, 0, 0, 0, List.of(), WRITTEN_CHECKED,
                        List.of(), null, false, of020 ? new Previous(1, 0, 0, 2, WRITTEN_EARLIER) : null),
                new HostResult("new.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null));
    }

    /**
     * What an export carries of a row: counts and finding names, not the texts of the issues or a replay. 0.1.0 wrote no
     * finding kind ({@code withKind} false); findings without a kind are all kept unless identical.
     */
    static HostResult asExported(HostResult r, boolean withKind) {
        return new HostResult(r.host(), r.domain(), r.status(), r.stealer(), r.work(), r.personal(), r.dbRecords(),
                r.findings().stream().map(f -> new Finding(withKind ? f.kind() : null, f.severity(), f.confidence(), f.name(),
                        null, null, null)).toList(),
                r.checkedAt(), r.sources(), r.login(), false, r.previous(), r.wholeDomain(), r.priority(), Triage.NONE);
    }

    @Test
    void projectBlockWrittenBy010LoadsWithEveryRow() {
        String saved = Goldens.read("project-0.1.0.json");
        assertTrue(saved.startsWith("{\"v\":2,"), saved);
        List<String> errors = new ArrayList<>();
        ResultStore store = loadProject("hirdman.radar.results", "project-0.1.0.json", errors);
        assertEquals(List.of(), errors);
        assertEquals(sorted(writtenRows(false)), sorted(store.all()));
    }

    @Test
    void projectBlockWrittenBy020LoadsWithEveryRow() {
        List<String> errors = new ArrayList<>();
        ResultStore store = loadProject("hirdman.radar.domain.example.com", "project-0.2.0.json", errors);
        assertEquals(List.of(), errors);
        assertEquals(sorted(writtenRows(true)), sorted(store.all()));
    }

    @Test
    void jsonExportWrittenBy010ImportsWithEveryRow() throws ResultsImport.Refused {
        String exported = Goldens.read("export-0.1.0.json");
        assertTrue(exported.contains("\"version\": \"0.1.0\""), exported);
        ResultsImport.Imported in = ResultsImport.parse(exported, FormatSample.NOW);
        assertEquals(List.of(), in.notes());
        assertEquals(0, in.skipped());
        assertEquals(sorted(writtenRows(false).stream().map(r -> asExported(r, false)).toList()), sorted(in.rows()));
        // 0.1.0 wrote no kind: every finding of every host arrives, not only the first.
        for (HostResult row : in.rows()) {
            HostResult written = writtenRows(false).stream().filter(r -> r.host().equals(row.host())).findFirst().orElseThrow();
            assertEquals(written.findings().stream().map(Finding::name).toList(), row.findings().stream().map(Finding::name).toList(),
                    row.host());
        }
    }

    @Test
    void jsonExportWrittenBy020ImportsWithEveryRow() throws ResultsImport.Refused {
        String exported = Goldens.read("export-0.2.0.json");
        assertTrue(exported.contains("\"version\": \"0.2.0\""), exported);
        ResultsImport.Imported in = ResultsImport.parse(exported, FormatSample.NOW);
        assertEquals(List.of(), in.notes());
        assertEquals(0, in.skipped());
        assertEquals(sorted(writtenRows(true).stream().map(r -> asExported(r, true)).toList()), sorted(in.rows()));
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
        for (String name : List.of("project-0.3.json", "project-0.2.json", "export-0.3.json", "export-0.3.csv",
                "project-0.1.0.json", "export-0.1.0.json", "project-0.2.0.json", "export-0.2.0.json")) {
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
