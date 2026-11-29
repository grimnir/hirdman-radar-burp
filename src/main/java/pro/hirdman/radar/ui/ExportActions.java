package pro.hirdman.radar.ui;

import java.awt.Component;
import java.awt.event.KeyEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.IntStream;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPopupMenu;
import javax.swing.SwingUtilities;
import javax.swing.filechooser.FileNameExtensionFilter;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.Version;
import pro.hirdman.radar.config.Options;
import pro.hirdman.radar.export.ResultsExport;
import pro.hirdman.radar.export.ResultsImport;
import pro.hirdman.radar.export.ResultsSummary;
import pro.hirdman.radar.export.TargetLists;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.DomainCard;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;

/**
 * The Export button and its menu: the rows shown as JSON, CSV, JSON Lines or target lists, the whole domain as a Markdown summary, and an import of a
 * JSON export (offline review, sharing in a team) that sends nothing anywhere.
 */
final class ExportActions {

    static final String EXPORT_FAILED = "Could not save the export. Details are in the extension's Errors tab.";
    static final String NO_BURP_ISSUES = "Burp holds no Hirdman Radar issues for this domain yet, so there is no report to write."
            + " A check adds them, and Create issues for selected hosts adds them by hand.";
    static final String IMPORT_ONLY = " Only a JSON export of Hirdman Radar can be imported.";

    /** The arrow says the button opens a menu. */
    final JButton button = new JButton("Export \u25BE");
    final JPopupMenu menu = new JPopupMenu();
    /** Asks where to save the export; tests replace it. */
    Function<String, Optional<Path>> saveDialog = this::chooseFile;
    /** Writes the text to a file; tests replace it. */
    Writer writer = (path, text) -> Files.writeString(path, text, StandardCharsets.UTF_8);

    @FunctionalInterface
    interface Writer {
        void write(Path path, String text) throws IOException;
    }
    /** Writes Burp's HTML report of the issues of the hosts to the file and returns how many issues it holds; 0 writes nothing. */
    @FunctionalInterface
    interface BurpReportWriter {
        int write(List<String> hosts, Path path) throws IOException;
    }

    /** The overview of all domains while it is on screen, else null; the tab sets it. The row exports are off then. */
    Supplier<@Nullable DomainsOverviewModel> overview = () -> null;
    private final JMenuItem jsonItem = new JMenuItem("JSON...");
    private final JMenuItem csvItem = new JMenuItem("CSV...");
    private final JMenuItem linesItem = new JMenuItem("JSON Lines...");
    private final JMenuItem targetsItem = new JMenuItem("Targets...");
    private @Nullable JMenuItem burpReportItem;
    private @Nullable BurpReportWriter burpReport;
    /** Asks where to write the target lists; tests replace it. */
    Supplier<Optional<Path>> folderDialog = this::chooseFolder;
    /** Asks which export to import; tests replace it. */
    Supplier<Optional<Path>> openDialog = this::chooseImport;
    /** A larger file is not read; tests lower it. */
    long maxImportBytes = ResultsImport.MAX_CHARS;

    private final ResultsTableModel model;
    private final ResultStore store;
    private final Supplier<Options> options;
    private final Predicate<String> inScope;
    private final Executor background;
    private final TabLog log;
    private final Consumer<String> message;
    private final Consumer<String> clipboard;
    private final Supplier<Component> parent;
    private final Consumer<Component> theme;

    /**
     * {@code inScope} asks Burp's scope about a host; {@code message} and {@code clipboard} tell the user and copy text;
     * {@code parent} gives the window the file chooser opens over, {@code theme} styles it.
     */
    ExportActions(ResultsTableModel model, ResultStore store, Supplier<Options> options, Predicate<String> inScope,
            Executor background, TabLog log, Consumer<String> message, Consumer<String> clipboard, Supplier<Component> parent,
            Consumer<Component> theme) {
        this.model = model;
        this.store = store;
        this.options = options;
        this.inScope = inScope;
        this.background = background;
        this.log = log;
        this.message = message;
        this.clipboard = clipboard;
        this.parent = parent;
        this.theme = theme;
        buildMenu();
    }

    private void buildMenu() {
        jsonItem.addActionListener(e -> export("json"));
        csvItem.addActionListener(e -> export("csv"));
        linesItem.addActionListener(e -> export("jsonl"));
        targetsItem.addActionListener(e -> exportTargets());
        targetsItem.setToolTipText("Writes hosts.txt, urls.txt and login-pages.txt for your own tools. Nothing is sent to the hosts.");
        JMenuItem summary = new JMenuItem("Copy summary");
        summary.addActionListener(e -> copySummary());
        menu.add(jsonItem);
        menu.add(csvItem);
        menu.add(linesItem);
        menu.add(targetsItem);
        menu.addSeparator();
        menu.add(summary);
        JMenuItem importJson = new JMenuItem("Import JSON...");
        importJson.addActionListener(e -> importJson());
        menu.addSeparator();
        menu.add(importJson);
        button.setMnemonic(KeyEvent.VK_E);
        button.addActionListener(e -> menu.show(button, 0, button.getHeight()));
    }

    /** Turns the row exports off while the overview of all domains is shown: it has no rows. */
    void syncItems() {
        boolean rows = overview.get() == null;
        jsonItem.setEnabled(rows);
        csvItem.setEnabled(rows);
        linesItem.setEnabled(rows);
        targetsItem.setEnabled(rows);
        if (burpReportItem != null) {
            burpReportItem.setEnabled(rows);
        }
    }

    /** Adds "Burp report (HTML)..." under the other exports; only where Burp has issues (Professional). */
    void offerBurpReport(BurpReportWriter writer) {
        burpReport = writer;
        JMenuItem item = new JMenuItem("Burp report (HTML)...");
        item.setToolTipText("Burp's own report of the Hirdman Radar issues of this domain, with their counts and source names.");
        item.addActionListener(e -> exportBurpReport());
        burpReportItem = item;
        menu.insert(item, menu.getComponentIndex(targetsItem) + 1);
        syncItems();
    }

    /** The rows shown (domain and filter), written in the background. */
    private void export(String ext) {
        if (overview.get() != null) {
            return;
        }
        List<HostResult> rows = IntStream.range(0, model.getRowCount()).mapToObj(model::rowAt).toList();
        String domain = model.domain();
        Optional<Path> path = saveDialog.apply(ResultsExport.fileName(domain, ext));
        if (path.isEmpty()) {
            return;
        }
        String site = options.get().issueOptions().site();
        DomainCard card = domain == null ? null : store.card(domain).orElse(null);
        background.execute(() -> write(path.get(), ext, domain, rows, site, card));
    }

    private void write(Path path, String ext, @Nullable String domain, List<HostResult> rows, @Nullable String site,
            @Nullable DomainCard card) {
        try {
            String text = switch (ext) {
                case "json" -> ResultsExport.json(domain, rows, inScope, site, Version.current(), Instant.now(), card);
                case "jsonl" -> ResultsExport.jsonLines(rows, inScope, Version.current(), Instant.now());
                default -> ResultsExport.csv(rows, inScope);
            };
            replace(path, text);
            log.info("Hirdman Radar: exported " + StatusText.count(rows.size(), "host") + " to " + path);
        } catch (IOException e) {
            log.error("Hirdman Radar: export to " + path + " failed: " + e);
            SwingUtilities.invokeLater(() -> message.accept(EXPORT_FAILED));
        } catch (RuntimeException e) {
            log.error("Hirdman Radar: export to " + path + " failed", e);
            SwingUtilities.invokeLater(() -> message.accept(EXPORT_FAILED));
        }
    }

    /** hosts.txt, urls.txt and login-pages.txt of the rows shown, written in the background to the folder chosen. */
    private void exportTargets() {
        if (overview.get() != null) {
            return;
        }
        List<HostResult> rows = IntStream.range(0, model.getRowCount()).mapToObj(model::rowAt).toList();
        Optional<Path> dir = folderDialog.get();
        if (dir.isEmpty()) {
            return;
        }
        background.execute(() -> writeTargets(dir.get(), rows));
    }

    private void writeTargets(Path dir, List<HostResult> rows) {
        try {
            replace(dir.resolve(TargetLists.HOSTS_FILE), TargetLists.hosts(rows));
            replace(dir.resolve(TargetLists.URLS_FILE), TargetLists.urls(rows));
            replace(dir.resolve(TargetLists.LOGIN_PAGES_FILE), TargetLists.loginPages(rows));
            log.info("Hirdman Radar: wrote target lists of " + StatusText.count(rows.size(), "host") + " to " + dir);
        } catch (IOException e) {
            log.error("Hirdman Radar: target lists in " + dir + " failed: " + e);
            SwingUtilities.invokeLater(() -> message.accept(EXPORT_FAILED));
        } catch (RuntimeException e) {
            log.error("Hirdman Radar: target lists in " + dir + " failed", e);
            SwingUtilities.invokeLater(() -> message.accept(EXPORT_FAILED));
        }
    }

    /** Burp's HTML report of the radar issues of every host of the domain on screen, made in the background. */
    private void exportBurpReport() {
        BurpReportWriter writer = burpReport;
        String domain = model.domain();
        if (writer == null || domain == null || overview.get() != null) {
            return;
        }
        List<String> hosts = store.domain(domain).stream().map(HostResult::host).toList();
        Optional<Path> path = saveDialog.apply(ResultsExport.fileName(domain, "html"));
        if (path.isEmpty()) {
            return;
        }
        background.execute(() -> {
            try {
                int issues = writer.write(hosts, path.get());
                if (issues == 0) {
                    SwingUtilities.invokeLater(() -> message.accept(NO_BURP_ISSUES));
                } else {
                    log.info("Hirdman Radar: wrote the Burp report of " + StatusText.count(issues, "issue") + " to " + path.get());
                }
            } catch (IOException e) {
                log.error("Hirdman Radar: Burp report to " + path.get() + " failed: " + e);
                SwingUtilities.invokeLater(() -> message.accept(EXPORT_FAILED));
            } catch (RuntimeException e) {
                log.error("Hirdman Radar: Burp report to " + path.get() + " failed", e);
                SwingUtilities.invokeLater(() -> message.accept(EXPORT_FAILED));
            }
        });
    }

    /**
     * Writes a temporary file beside {@code path}, then moves it over: a write cut short, as by an unload, leaves the old
     * file whole. The temporary file goes on any failure.
     */
    private void replace(Path path, String text) throws IOException {
        if (Files.isDirectory(path)) {
            throw new IOException(path + " is a directory");
        }
        Path dir = path.toAbsolutePath().getParent();
        Path temp = Files.createTempFile(dir, "." + path.getFileName(), ".tmp");
        try {
            writer.write(temp, text);
            try {
                Files.move(temp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    /** The whole domain, whatever the filter, as Markdown for a report; in the overview, every domain under one title. */
    private void copySummary() {
        DomainsOverviewModel all = overview.get();
        if (all != null) {
            clipboard.accept(all.summary(options.get().issueOptions().site(), Instant.now()));
            return;
        }
        String domain = model.domain();
        if (domain != null) {
            clipboard.accept(ResultsSummary.markdown(domain, store.domain(domain), options.get().issueOptions().site(), Instant.now(),
                    store.history(domain)));
        }
    }

    /** Reads the chosen export in the background and merges it; the file is checked whole before any row is added. */
    void importJson() {
        openDialog.get().ifPresent(p -> background.execute(() -> read(p)));
    }

    private void read(Path path) {
        String name = String.valueOf(path.getFileName());
        String json;
        try {
            if (Files.size(path) > maxImportBytes) {
                refuse(path, name, "the file is too large");
                return;
            }
            json = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException | RuntimeException e) {
            log.error("Hirdman Radar: import of " + path + " failed: " + e);
            SwingUtilities.invokeLater(() -> message.accept("Could not read " + name + ". Details are in the extension's Errors tab."));
            return;
        }
        ResultsImport.Imported in;
        try {
            in = ResultsImport.parse(json, Instant.now());
        } catch (ResultsImport.Refused e) {
            refuse(path, name, e.getMessage());
            return;
        }
        ResultStore.Merged m = store.merge(in.rows());
        // The file's card fills a domain that has none; a card from a scan here is newer than a file.
        String cardDomain = in.domain();
        DomainCard card = in.card();
        if (cardDomain != null && card != null && store.card(cardDomain).isEmpty() && !store.domain(cardDomain).isEmpty()) {
            store.card(cardDomain, card);
        }
        log.info("Hirdman Radar: imported " + StatusText.count(in.rows().size(), "host") + " from " + path + ": " + m.added() + " new, "
                + m.updated() + " updated, " + m.kept() + " kept" + (m.full() > 0 ? ", " + m.full() + " left out" : "")
                + (in.skipped() > 0 ? "; skipped " + in.skipped() + ": " + skippedList(in) : ""));
        SwingUtilities.invokeLater(() -> message.accept(importedText(name, m, in)));
    }

    private void refuse(Path path, String name, @Nullable String why) {
        log.error("Hirdman Radar: import of " + path + " refused: " + why);
        SwingUtilities.invokeLater(() -> message.accept("Could not import " + name + ": " + why + "." + IMPORT_ONLY));
    }

    /** What a newer file had that this version skipped: the first few, then how many more. */
    private static String skippedList(ResultsImport.Imported in) {
        int more = in.skipped() - in.notes().size();
        return String.join("; ", in.notes()) + (more > 0 ? "; and " + more + " more" : "");
    }

    static String importedText(String name, ResultStore.Merged m, ResultsImport.Imported in) {
        List<String> parts = new ArrayList<>();
        if (m.added() > 0) {
            parts.add(StatusText.count(m.added(), "new host"));
        }
        if (m.updated() > 0) {
            parts.add(m.updated() + " updated with a newer check");
        }
        if (m.kept() > 0) {
            parts.add(m.kept() + " kept (the project's check is as new or newer)");
        }
        if (m.full() > 0) {
            parts.add(m.full() + " left out (the project holds as many hosts as it can)");
        }
        return "Imported " + name + ": " + (parts.isEmpty() ? "no hosts" : String.join(", ", parts))
                + ". Nothing was sent to the radar server."
                + (in.skipped() > 0 ? " Skipped as unknown to this version: " + skippedList(in) + "." : "");
    }

    private Optional<Path> chooseImport() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Import results");
        chooser.setFileFilter(new FileNameExtensionFilter("Hirdman Radar JSON export", "json"));
        theme.accept(chooser);
        return chooser.showOpenDialog(parent.get()) == JFileChooser.APPROVE_OPTION ? Optional.of(chooser.getSelectedFile().toPath())
                : Optional.empty();
    }

    /** A folder dialog that asks before replacing a target list already in it. */
    private Optional<Path> chooseFolder() {
        List<String> names = List.of(TargetLists.HOSTS_FILE, TargetLists.URLS_FILE, TargetLists.LOGIN_PAGES_FILE);
        JFileChooser chooser = new JFileChooser() {
            @Override
            public void approveSelection() {
                File dir = getSelectedFile();
                boolean exists = dir != null && names.stream().anyMatch(n -> new File(dir, n).exists());
                if (exists && JOptionPane.showConfirmDialog(this, "A target list already exists in " + dir.getName() + ". Replace it?",
                        "Export", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) {
                    return;
                }
                super.approveSelection();
            }
        };
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        chooser.setDialogTitle("Folder for hosts.txt, urls.txt and login-pages.txt");
        theme.accept(chooser);
        return chooser.showSaveDialog(parent.get()) == JFileChooser.APPROVE_OPTION ? Optional.of(chooser.getSelectedFile().toPath())
                : Optional.empty();
    }

    /** A save dialog that adds the extension and asks before replacing a file. */
    private Optional<Path> chooseFile(String name) {
        String ext = name.substring(name.lastIndexOf('.'));
        JFileChooser chooser = new JFileChooser() {
            @Override
            public void approveSelection() {
                File f = getSelectedFile();
                if (!f.getName().toLowerCase(Locale.ROOT).endsWith(ext)) {
                    f = new File(f.getParentFile(), f.getName() + ext);
                    setSelectedFile(f);
                }
                if (f.exists() && JOptionPane.showConfirmDialog(this, f.getName() + " already exists. Replace it?", "Export",
                        JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) {
                    return;
                }
                super.approveSelection();
            }
        };
        chooser.setDialogTitle("Export results");
        chooser.setSelectedFile(new File(name));
        theme.accept(chooser);
        return chooser.showSaveDialog(parent.get()) == JFileChooser.APPROVE_OPTION ? Optional.of(chooser.getSelectedFile().toPath())
                : Optional.empty();
    }
}
