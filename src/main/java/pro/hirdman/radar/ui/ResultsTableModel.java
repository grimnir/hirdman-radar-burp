package pro.hirdman.radar.ui;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import javax.swing.table.AbstractTableModel;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.export.ResultsExport;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;

/** Rows of one domain, filtered, highest risk first. Reads the store only in {@link #refresh()}. */
public final class ResultsTableModel extends AbstractTableModel {

    static final int HOST = 0;
    static final int RISK = 1;
    static final int SCOPE = 2;
    static final int TYPE = 3;
    static final int STEALER = 4;
    static final int WORK = 5;
    static final int PERSONAL = 6;
    static final int DB = 7;
    static final int CHANGE = 8;
    static final int LATEST = 9;
    static final int LOGIN = 10;
    static final int BURP = 11;
    static final int TRAFFIC = 12;
    static final int STATUS = 13;
    /** The columns of the copied CSV: those of earlier versions, without the two that come from Burp. */
    private static final List<Integer> COPIED = List.of(HOST, RISK, SCOPE, TYPE, STEALER, WORK, PERSONAL, DB, CHANGE, LATEST, LOGIN,
            STATUS);
    private static final DateTimeFormatter AT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);
    private static final List<String> COLUMNS = List.of("Host", "Risk", "Scope", "Type", "Infostealer", "Work", "Host logins", "DB records",
            "Change", "Latest breach", "Login page", "Burp issues", "Traffic", "Status");
    private static final Comparator<Row> ORDER = Comparator.comparing((Row r) -> r.result().risk()).reversed()
            .thenComparing(r -> r.result().host());

    private record Row(HostResult result, boolean inScope, boolean seen, int burpIssues, @Nullable Boolean traffic) {
    }

    private final ResultStore store;
    private final Predicate<String> inScope;
    private @Nullable String domain;
    private ResultsFilter filter = ResultsFilter.ALL;
    private List<Row> rows = List.of();
    private String summary = "";
    private String cardLine = "";
    private long leaksOutOfScope;
    private HostMarks marks = HostMarks.NONE;
    /** The host count of the domain the marks were last told about. */
    private int shownHosts = -1;
    private Optional<RestCheck> rest = Optional.empty();
    /** Burp's scope check is not free, and a refresh runs up to four times a second during a scan. */
    private final Map<String, Boolean> scopeCache = new HashMap<>();

    /** {@code inScope} takes a host name. */
    public ResultsTableModel(ResultStore store, Predicate<String> inScope) {
        this.store = store;
        this.inScope = inScope;
    }

    public @Nullable String domain() {
        return domain;
    }

    /** What Burp knows about the hosts; the next refresh shows it. */
    public void setMarks(HostMarks m) {
        marks = m;
        shownHosts = -1;
        refresh();
    }

    public void setDomain(@Nullable String d) {
        domain = d;
        shownHosts = -1;
        scopeCache.clear();
        refresh();
    }

    public ResultsFilter filter() {
        return filter;
    }

    public void setFilter(ResultsFilter f) {
        filter = f;
        refresh();
    }

    public void refresh() {
        List<HostResult> all = domain == null ? List.of() : store.domain(domain);
        if (domain != null && all.size() != shownHosts) {
            shownHosts = all.size();
            marks.shown(domain);
        }
        List<Row> scoped = all.stream().map(r -> new Row(r, inScope(r.host()), store.seenInResponses(r.host()),
                marks.burpIssues(r.host()), marks.traffic(r.host()))).toList();
        List<Row> next = scoped.stream().filter(r -> filter.keeps(r.result(), r.inScope(), r.burpIssues(), r.traffic()))
                .sorted(ORDER).toList();
        leaksOutOfScope = scoped.stream().filter(r -> !r.inScope() && r.result().hasLeaks()).count();
        summary = summary(all);
        String d = domain;
        cardLine = d == null ? "" : store.card(d).map(c -> c.line(d)).orElse("");
        rest = RestCheck.of(domain, all, this::inScope);
        // An unchanged poll page must not reset the selection and the sort.
        if (!next.equals(rows)) {
            rows = next;
            fireTableDataChanged();
        }
    }

    private String summary(List<HostResult> all) {
        if (domain == null) {
            return "";
        }
        long leaks = all.stream().filter(HostResult::hasLeaks).count();
        long notCheckedYet = all.stream().filter(r -> r.status() == HostStatus.FOUND).count();
        long failed = all.stream().filter(r -> r.status() == HostStatus.NOT_CHECKED).count();
        return StatusText.summary(all.size(), leaks, notCheckedYet, failed);
    }

    /** The domain's card from its last scan as one line, or "" when the server sent none. */
    public String cardLine() {
        return cardLine;
    }

    /** Found subdomains of a checked domain, whatever the filter. */
    Optional<RestCheck> rest() {
        return rest;
    }

    /** Hosts of the domain with leaks outside Burp's scope, whatever the filter. */
    public long leaksOutOfScope() {
        return leaksOutOfScope;
    }

    /** Burp's scope for the host, asked once until {@link #forgetScope}. */
    public boolean inScope(String host) {
        return scopeCache.computeIfAbsent(host, inScope::test);
    }

    /** "120 hosts, 9 with leaks, 40 not checked yet, 3 failed" over the whole domain, whatever the filter. */
    public String summary() {
        return summary;
    }

    public HostResult rowAt(int row) {
        return rows.get(row).result();
    }

    /** Hosts of the domain the account check could not reach, filter aside. */
    public List<String> failed() {
        return domain == null ? List.of()
                : store.domain(domain).stream().filter(r -> r.status() == HostStatus.NOT_CHECKED).map(HostResult::host).toList();
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.size();
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS.get(column);
    }

    @Override
    public Class<?> getColumnClass(int column) {
        return switch (column) {
            case RISK -> Risk.class;
            case HOST, SCOPE, TYPE, CHANGE, LATEST, LOGIN, STATUS, TRAFFIC -> String.class;
            default -> Object.class;
        };
    }

    /** Counts are numbers once the host is checked, blank before: unknown is not zero. */
    @Override
    public Object getValueAt(int row, int column) {
        Row r = rows.get(row);
        HostResult h = r.result();
        boolean counted = h.checked();
        return switch (column) {
            case HOST -> h.host();
            case RISK -> h.risk();
            case SCOPE -> r.inScope() ? "in" : "out";
            case TYPE -> h.typeLabel();
            case STEALER -> counted ? h.stealer() : "";
            case WORK -> counted ? h.work() : "";
            case PERSONAL -> counted ? h.personal() : "";
            case DB -> counted ? h.dbRecords() : "";
            case CHANGE -> h.changeText();
            case LATEST -> Objects.toString(h.latestBreach(), "");
            case LOGIN -> h.login() == null ? "" : h.login().label();
            case STATUS -> r.seen() ? h.status().label() + " (seen in responses)" : h.status().label();
            case BURP -> r.burpIssues() < 0 ? "" : r.burpIssues();
            case TRAFFIC -> r.traffic() == null ? "" : r.traffic() ? "yes" : "no";
            default -> throw new IndexOutOfBoundsException(column);
        };
    }

    /** The cell as the table shows it. */
    public String text(int row, int column) {
        Object v = getValueAt(row, column);
        return v instanceof Risk risk ? risk.label() : String.valueOf(v);
    }

    /** CSV of the given model rows, column names first, quoted and defused as the CSV export does. */
    public String csv(int[] modelRows) {
        StringBuilder b = new StringBuilder(COPIED.stream().map(COLUMNS::get).collect(Collectors.joining(","))).append('\n');
        for (int row : modelRows) {
            for (int i = 0; i < COPIED.size(); i++) {
                b.append(i == 0 ? "" : ",").append(ResultsExport.cell(text(row, COPIED.get(i))));
            }
            b.append('\n');
        }
        return b.toString();
    }

    /** "Checked 2026-11-18 11:05 UTC" ("Last tried" after a failed check) for the Status cell's tooltip; null if never checked. */
    public @Nullable String statusText(int row) {
        HostResult h = rows.get(row).result();
        if (h.checkedAt() == null || h.status() == HostStatus.FOUND) {
            return null;
        }
        return (h.status() == HostStatus.NOT_CHECKED ? "Last tried " : "Checked ") + AT.format(h.checkedAt()) + " UTC";
    }

    /** The previous check's counts for the Change cell's tooltip; null when there is nothing to compare. */
    public @Nullable String previousText(int row) {
        HostResult h = rows.get(row).result();
        HostResult.Previous p = h.previous();
        if (!h.checked() || p == null) {
            return null;
        }
        if (p.first()) {
            return "First check of this host.";
        }
        return "Previous check " + AT.format(p.checkedAt()) + " UTC: Infostealer " + p.stealer() + ", Work " + p.work()
                + ", Host logins " + p.personal() + ", DB records " + p.dbRecords() + "."
                + (p.wholeDomain() == h.wholeDomain() ? "" : " DB records are not compared: they were counted for "
                        + (p.wholeDomain() ? "the whole domain" : "the host alone") + " then and for "
                        + (h.wholeDomain() ? "the whole domain" : "the host alone") + " now.");
    }

    /** What the DB records of a domain scan's root count, for the DB cell's tooltip; null for any other row. */
    public @Nullable String dbText(int row) {
        HostResult h = rows.get(row).result();
        return h.checked() && h.wholeDomain() ? "DB records for the domain and all its subdomains." : null;
    }

    /**
     * "Breach sources: name count (date or no date); ..." and a note that newer leaks may exist, for the row's tooltip, or null
     * without sources. Never starts with "<html>".
     */
    public @Nullable String sourcesText(int row) {
        List<BreachSource> sources = rows.get(row).result().sources();
        return sources.isEmpty() ? null : "Breach sources: " + sources.stream()
                .map(s -> s.name() + " " + s.count() + " (" + Objects.requireNonNullElse(s.date(), "no date") + ")")
                .collect(Collectors.joining("; ")) + ". Newer leaks may exist: not every record is dated.";
    }

    /** Burp's scope changed: the next refresh asks Burp again. */
    public void forgetScope() {
        scopeCache.clear();
    }
}
