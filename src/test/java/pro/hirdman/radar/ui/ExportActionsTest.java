package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.config.Options;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.ResultStore;

class ExportActionsTest {

    final ResultStore store = new ResultStore();
    final Set<String> scope = new HashSet<>();
    final ResultsTableModel model = new ResultsTableModel(store, scope::contains);
    final TestLog log = new TestLog();
    final List<String> said = new ArrayList<>();
    final List<String> copied = new ArrayList<>();
    final ExportActions actions = new ExportActions(model, store, Options::defaults, scope::contains, Runnable::run, log,
            said::add, copied::add, JPanel::new, c -> { });

    void checked(String host, String severity) {
        List<Finding> f = severity == null ? List.of() : List.of(new Finding("k", severity, "tentative", "Leak", "", "", ""));
        store.apply("example.com", new Check(false, host, 0, 0, 0, 0, 1, true, f), Instant.EPOCH);
    }

    void notChecked(String host) {
        store.apply("example.com", new Check(false, host, 0, 0, 0, 0, 0, false, List.of()), Instant.EPOCH);
    }

    JMenuItem item(String text) {
        for (Component c : actions.menu.getComponents()) {
            if (c instanceof JMenuItem i && i.getText().equals(text)) {
                return i;
            }
        }
        throw new AssertionError("no export item " + text);
    }

    @Test
    void theMenuOffersTheExportsTheSummaryAndTheImport() {
        assertEquals("Export \u25BE", actions.button.getText());
        assertEquals(java.awt.event.KeyEvent.VK_E, actions.button.getMnemonic());
        List<String> items = new ArrayList<>();
        for (Component c : actions.menu.getComponents()) {
            if (c instanceof JMenuItem i) {
                items.add(i.getText());
            }
        }
        assertEquals(List.of("JSON...", "CSV...", "JSON Lines...", "Targets...", "Copy summary", "Import JSON..."), items);
    }

    @Test
    void exportWritesTheRowsShown(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        notChecked("b.example.com");
        model.setDomain("example.com");
        Path out = dir.resolve("r.json");
        List<String> asked = new ArrayList<>();
        actions.saveDialog = name -> {
            asked.add(name);
            return Optional.of(out);
        };
        item("JSON...").doClick(0);
        assertEquals(List.of("hirdman-radar-example.com.json"), asked);
        String json = Files.readString(out);
        assertTrue(json.contains("\"host\": \"a.example.com\""), json);
        assertTrue(json.contains("\"host\": \"b.example.com\""), json);
        assertTrue(json.contains("\"report_url\": \"https://scan.hirdman.pro/?domain=example.com\""), json);
        assertEquals(List.of("Hirdman Radar: exported 2 hosts to " + out), log.infos);
    }

    @Test
    void jsonLinesWritesOneLinePerShownHostAndNeverTheNote(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        store.triage(List.of("a.example.com"),
                t -> new pro.hirdman.radar.model.Triage(pro.hirdman.radar.model.Triage.Status.REPORTED, "Secret remark"));
        model.setDomain("example.com");
        model.setFilter(ResultsFilter.WITH_LEAKS);
        Path out = dir.resolve("r.jsonl");
        List<String> asked = new ArrayList<>();
        actions.saveDialog = name -> {
            asked.add(name);
            return Optional.of(out);
        };
        item("JSON Lines...").doClick(0);
        assertEquals(List.of("hirdman-radar-example.com.jsonl"), asked);
        String text = Files.readString(out);
        assertEquals(1, text.lines().count(), text);
        assertTrue(text.contains("\"host.name\":\"a.example.com\""), text);
        assertTrue(text.contains("\"tool.version\":\"" + pro.hirdman.radar.Version.current() + "\""), text);
        assertFalse(text.contains("Secret"), text);
        assertEquals(List.of("Hirdman Radar: exported 1 host to " + out), log.infos);
        assertEquals(List.of("r.jsonl"), names(dir));
    }

    @Test
    void targetsWriteThreeFilesFromTheShownRows(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        store.noteLogin("a.example.com", new pro.hirdman.radar.model.LoginPage(pro.hirdman.radar.model.LoginPage.Kind.KNOWN_PATH,
                "FortiGate SSL VPN", "/remote/login"));
        model.setDomain("example.com");
        model.setFilter(ResultsFilter.WITH_LEAKS);
        Files.writeString(dir.resolve("hosts.txt"), "old");
        actions.folderDialog = () -> Optional.of(dir);
        item("Targets...").doClick(0);
        assertEquals("a.example.com\n", Files.readString(dir.resolve("hosts.txt")));
        assertEquals("https://a.example.com/\n", Files.readString(dir.resolve("urls.txt")));
        assertEquals("https://a.example.com/remote/login\n", Files.readString(dir.resolve("login-pages.txt")));
        assertEquals(List.of("hosts.txt", "login-pages.txt", "urls.txt"), names(dir));
        assertEquals(1, log.infos.size());
        assertTrue(log.infos.get(0).startsWith("Hirdman Radar: wrote target lists of 1 host to " + dir), log.infos.get(0));
    }

    @Test
    void aCancelledTargetsExportWritesNothingAndAFailedOneIsSaid(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        actions.folderDialog = Optional::empty;
        item("Targets...").doClick(0);
        assertEquals(List.of(), log.infos);
        actions.folderDialog = () -> Optional.of(dir.resolve("missing"));
        item("Targets...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of(ExportActions.EXPORT_FAILED), said);
        assertEquals(1, log.errors.size());
    }

    @Test
    void theNewExportsAreOffInTheOverview() {
        checked("a.example.com", "high");
        DomainsOverviewModel overview = new DomainsOverviewModel(store);
        overview.refresh();
        actions.offerBurpReport((hosts, path) -> 1);
        actions.overview = () -> overview;
        actions.syncItems();
        for (String name : List.of("JSON Lines...", "Targets...", "Burp report (HTML)...")) {
            assertFalse(item(name).isEnabled(), name);
        }
        actions.overview = () -> null;
        actions.syncItems();
        for (String name : List.of("JSON Lines...", "Targets...", "Burp report (HTML)...")) {
            assertTrue(item(name).isEnabled(), name);
        }
    }

    @Test
    void theBurpReportItemIsThereOnlyWhereBurpHasIssues() {
        assertThrows(AssertionError.class, () -> item("Burp report (HTML)..."));
    }

    @Test
    void theBurpReportIsWrittenForTheHostsOfTheDomainOnScreenWhateverTheFilter(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        checked("b.example.com", null);
        model.setDomain("example.com");
        model.setFilter(ResultsFilter.WITH_LEAKS);
        List<List<String>> asked = new ArrayList<>();
        List<Path> paths = new ArrayList<>();
        actions.offerBurpReport((hosts, path) -> {
            asked.add(hosts);
            paths.add(path);
            return 3;
        });
        Path out = dir.resolve("r.html");
        List<String> names = new ArrayList<>();
        actions.saveDialog = name -> {
            names.add(name);
            return Optional.of(out);
        };
        item("Burp report (HTML)...").doClick(0);
        assertEquals(List.of("hirdman-radar-example.com.html"), names);
        assertEquals(List.of(List.of("a.example.com", "b.example.com")), asked);
        assertEquals(List.of(out), paths);
        assertEquals(List.of("Hirdman Radar: wrote the Burp report of 3 issues to " + out), log.infos);
    }

    @Test
    void theBurpReportRunsOffTheEventThread(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        List<Boolean> onEdt = new ArrayList<>();
        java.util.concurrent.ExecutorService other = java.util.concurrent.Executors.newSingleThreadExecutor();
        try {
            ExportActions off = new ExportActions(model, store, Options::defaults, scope::contains, other, log, said::add,
                    copied::add, JPanel::new, c -> { });
            off.offerBurpReport((hosts, path) -> {
                onEdt.add(SwingUtilities.isEventDispatchThread());
                return 1;
            });
            off.saveDialog = name -> Optional.of(dir.resolve("r.html"));
            for (Component c : off.menu.getComponents()) {
                if (c instanceof JMenuItem i && i.getText().equals("Burp report (HTML)...")) {
                    SwingUtilities.invokeAndWait(() -> i.doClick(0));
                }
            }
            other.shutdown();
            assertTrue(other.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS));
        } finally {
            other.shutdownNow();
        }
        assertEquals(List.of(false), onEdt);
    }

    @Test
    void aBurpReportWithoutIssuesSaysSoAndWritesNothing(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        actions.offerBurpReport((hosts, path) -> 0);
        actions.saveDialog = name -> Optional.of(dir.resolve("r.html"));
        item("Burp report (HTML)...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of(ExportActions.NO_BURP_ISSUES), said);
        assertEquals(List.of(), names(dir));
    }

    @Test
    void aBurpReportThatFailsIsLoggedAndSaid(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        actions.offerBurpReport((hosts, path) -> {
            throw new IllegalStateException("Burp refused");
        });
        actions.saveDialog = name -> Optional.of(dir.resolve("r.html"));
        item("Burp report (HTML)...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of(ExportActions.EXPORT_FAILED), said);
        assertEquals(1, log.errors.size());
    }

    @Test
    void copySummaryCopiesTheWholeDomainWhateverTheFilter() {
        checked("a.example.com", "high");
        notChecked("b.example.com");
        model.setDomain("example.com");
        model.setFilter(ResultsFilter.FAILED);
        item("Copy summary").doClick(0);
        assertEquals(1, copied.size());
        assertTrue(copied.get(0).startsWith("## Hirdman Radar: example.com\n\n2 hosts, 1 with leaks, 1 failed."), copied.get(0));
        assertTrue(copied.get(0).contains("| a.example.com | High |"), copied.get(0));
        assertTrue(copied.get(0).contains("https://scan.hirdman.pro/?domain=example.com"), copied.get(0));
    }

    @Test
    void inTheOverviewTheSummaryCoversEveryDomainAndTheHostExportsAreOff() {
        checked("a.example.com", "high");
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 1, true, List.of()), Instant.EPOCH);
        DomainsOverviewModel overview = new DomainsOverviewModel(store);
        overview.refresh();
        actions.overview = () -> overview;
        actions.syncItems();
        item("Copy summary").doClick(0);
        assertEquals(1, copied.size());
        assertTrue(copied.get(0).startsWith("# Hirdman Radar: all domains\n\n## Hirdman Radar: example.com"), copied.get(0));
        assertTrue(copied.get(0).contains("## Hirdman Radar: other.org"), copied.get(0));
        assertFalse(item("JSON...").isEnabled());
        assertFalse(item("CSV...").isEnabled());
        assertTrue(item("Import JSON...").isEnabled());
        actions.overview = () -> null;
        actions.syncItems();
        assertTrue(item("JSON...").isEnabled());
        assertTrue(item("CSV...").isEnabled());
    }

    @Test
    void noSummaryWithoutADomainOnScreen() {
        item("Copy summary").doClick(0);
        assertEquals(List.of(), copied);
    }

    @Test
    void csvExportToAPlaceThatCannotBeWrittenIsLoggedAndSaid(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        actions.saveDialog = name -> Optional.of(dir);
        item("CSV...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of(ExportActions.EXPORT_FAILED), said);
        assertEquals(1, log.errors.size());
        assertTrue(log.errors.get(0).startsWith("Hirdman Radar: export to " + dir + " failed: "), log.errors.get(0));
        assertEquals(List.of(), log.causes, "a file that cannot be written is one line, without a stack");
    }

    /** The files in {@code dir}, by name. */
    static List<String> names(Path dir) throws java.io.IOException {
        try (java.util.stream.Stream<Path> files = Files.list(dir)) {
            return files.map(f -> f.getFileName().toString()).sorted().toList();
        }
    }

    @Test
    void anExportReplacesTheFileWholeAndLeavesNoTemporaryFile(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        Path out = dir.resolve("r.csv");
        Files.writeString(out, "old export");
        actions.saveDialog = name -> Optional.of(out);
        item("CSV...").doClick(0);
        assertTrue(Files.readString(out).contains("a.example.com"), Files.readString(out));
        assertEquals(List.of("r.csv"), names(dir));
    }

    @Test
    void aWriteCutShortLeavesTheOldFileWholeAndNoTemporaryFile(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        Path out = dir.resolve("r.csv");
        Files.writeString(out, "old export");
        // As an unload interrupting the write would: half the text, then a failure.
        actions.writer = (path, text) -> {
            Files.writeString(path, text.substring(0, text.length() / 2));
            throw new java.nio.channels.ClosedByInterruptException();
        };
        actions.saveDialog = name -> Optional.of(out);
        item("CSV...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals("old export", Files.readString(out));
        assertEquals(List.of("r.csv"), names(dir));
        assertEquals(List.of(ExportActions.EXPORT_FAILED), said);
    }

    @Test
    void aFailedExportLeavesNoTemporaryFileAndTheTargetAsItWas(@TempDir Path dir) throws Exception {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        Path out = dir.resolve("taken");
        Files.createDirectory(out);
        Files.writeString(out.resolve("keep.txt"), "kept");
        actions.saveDialog = name -> Optional.of(out);
        item("CSV...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of(ExportActions.EXPORT_FAILED), said);
        assertEquals(List.of("taken"), names(dir));
        assertEquals(List.of("keep.txt"), names(out));
    }

    @Test
    void anUnexpectedExportFailureKeepsItsStack(@TempDir Path dir) throws Exception {
        IllegalStateException broke = new IllegalStateException("scope broke");
        ExportActions failing = new ExportActions(model, store, Options::defaults, h -> {
            throw broke;
        }, Runnable::run, log, said::add, copied::add, JPanel::new, c -> { });
        checked("a.example.com", "high");
        model.setDomain("example.com");
        Path out = dir.resolve("r.csv");
        failing.saveDialog = name -> Optional.of(out);
        for (Component c : failing.menu.getComponents()) {
            if (c instanceof JMenuItem i && i.getText().equals("CSV...")) {
                i.doClick(0);
            }
        }
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of("Hirdman Radar: export to " + out + " failed"), log.errors);
        assertEquals(List.of(broke), log.causes);
    }

    @Test
    void aCancelledExportWritesNothing() {
        checked("a.example.com", "high");
        model.setDomain("example.com");
        actions.saveDialog = name -> Optional.empty();
        item("CSV...").doClick(0);
        assertEquals(List.of(), log.infos);
        assertEquals(List.of(), log.errors);
    }

    /** An export of two checked hosts, written where an import will read it. */
    Path exported(Path dir) throws Exception {
        ResultStore other = new ResultStore();
        other.apply("example.com", new Check(false, "a.example.com", 0, 0, 0, 0, 7, true,
                List.of(new Finding("stealer_logs", "high", "tentative", "Leak", "", "", ""))), Instant.parse("2026-11-17T10:00:00Z"));
        other.apply("example.com", new Check(false, "c.example.com", 0, 0, 0, 0, 0, true, List.of()),
                Instant.parse("2026-11-17T10:00:00Z"));
        Path file = dir.resolve("hirdman-radar-example.com.json");
        Files.writeString(file, pro.hirdman.radar.export.ResultsExport.json("example.com", other.all(), h -> true, null, "0.2.0",
                Instant.parse("2026-11-17T11:00:00Z")));
        return file;
    }

    @Test
    void importMergesAnExportAndSaysWhatChanged(@TempDir Path dir) throws Exception {
        Path file = exported(dir);
        checked("a.example.com", "high");
        List<HostResult> checks = new ArrayList<>();
        store.addCheckListener(checks::add);
        actions.openDialog = () -> Optional.of(file);
        item("Import JSON...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(7, store.host("a.example.com").orElseThrow().stealer(), "the file's check is newer");
        assertEquals(HostStatus.CLEAN, store.host("c.example.com").orElseThrow().status());
        assertEquals(List.of("Imported hirdman-radar-example.com.json: 1 new host, 1 updated with a newer check. Nothing was sent"
                + " to the radar server."), said);
        assertEquals(List.of("Hirdman Radar: imported 2 hosts from " + file + ": 1 new, 1 updated, 0 kept"), log.infos);
        assertEquals(List.of(), checks);
        actions.openDialog = () -> Optional.of(file);
        item("Import JSON...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals("Imported hirdman-radar-example.com.json: 2 kept (the project's check is as new or newer). Nothing was sent to"
                + " the radar server.", said.get(1));
    }

    @Test
    void aNewerFileIsImportedAndWhatWasSkippedIsListed(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("newer.json");
        Files.writeString(file, Files.readString(exported(dir)).replace("\"schema\": 2", "\"schema\": 3, \"extra\": 1")
                .replace("\"status\": \"clean\"", "\"status\": \"archived\""));
        actions.openDialog = () -> Optional.of(file);
        item("Import JSON...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of("a.example.com"), store.all().stream().map(HostResult::host).toList());
        assertEquals(List.of("Imported newer.json: 1 new host. Nothing was sent to the radar server. Skipped as unknown to this"
                + " version: unknown field \"extra\"; host 2 (c.example.com): unknown status \"archived\"."), said);
        assertEquals(List.of("Hirdman Radar: imported 1 host from " + file + ": 1 new, 0 updated, 0 kept; skipped 2: unknown field"
                + " \"extra\"; host 2 (c.example.com): unknown status \"archived\""), log.infos);
    }

    @Test
    void aFileThatIsNotAnExportIsRefusedAndNothingChanges(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("bad.json");
        Files.writeString(file, Files.readString(exported(dir)).replace("\"in_scope\"", "\"evil\""));
        actions.openDialog = () -> Optional.of(file);
        item("Import JSON...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of(), store.all());
        assertEquals(List.of("Could not import bad.json: host 1 (a.example.com): unknown field \"evil\". Only a JSON export of"
                + " Hirdman Radar can be imported."), said);
        assertEquals(List.of("Hirdman Radar: import of " + file + " refused: host 1 (a.example.com): unknown field \"evil\""),
                log.errors);
    }

    @Test
    void aFileTooLargeIsNotRead(@TempDir Path dir) throws Exception {
        Path file = exported(dir);
        actions.maxImportBytes = 10;
        actions.openDialog = () -> Optional.of(file);
        item("Import JSON...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of("Could not import hirdman-radar-example.com.json: the file is too large. Only a JSON export of Hirdman"
                + " Radar can be imported."), said);
        assertEquals(List.of(), store.all());
    }

    @Test
    void aFileThatCannotBeReadIsSaid(@TempDir Path dir) throws Exception {
        actions.openDialog = () -> Optional.of(dir.resolve("gone.json"));
        item("Import JSON...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of("Could not read gone.json. Details are in the extension's Errors tab."), said);
        assertEquals(1, log.errors.size());
    }

    @Test
    void aCancelledImportReadsNothing() {
        actions.openDialog = Optional::empty;
        item("Import JSON...").doClick(0);
        assertEquals(List.of(), said);
        assertEquals(List.of(), log.infos);
    }

    @Test
    void theDomainCardSurvivesExportAndImport(@TempDir Path dir) throws Exception {
        pro.hirdman.radar.model.DomainCard card = new pro.hirdman.radar.model.DomainCard(120L, 45L, "high", 612, 400);
        Path file = dir.resolve("card.json");
        Files.writeString(file, pro.hirdman.radar.export.ResultsExport.json("example.com", List.of(
                new HostResult("a.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), Instant.EPOCH)),
                h -> true, null, "0.3.0", Instant.parse("2026-11-17T11:00:00Z"), card));
        actions.openDialog = () -> Optional.of(file);
        item("Import JSON...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(card, store.card("example.com").orElseThrow());
        // A card from a scan here is newer than a file: the file does not replace it.
        pro.hirdman.radar.model.DomainCard mine = new pro.hirdman.radar.model.DomainCard(1L, null, null, null, null);
        store.card("example.com", mine);
        item("Import JSON...").doClick(0);
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals(mine, store.card("example.com").orElseThrow());
    }
}
