package pro.hirdman.radar.ui;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.swing.table.AbstractTableModel;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.export.ResultsExport;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.AttackOrder;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;
import pro.hirdman.radar.model.SourceStats;

/** Rows of one domain, filtered and searched, in start here order. Reads the store only in {@link #refresh()}. */
public final class ResultsTableModel extends AbstractTableModel {

    static final int HOST = 0;
    static final int START = 1;
    static final int RISK = 2;
    static final int SCOPE = 3;
    static final int TYPE = 4;
    static final int STEALER = 5;
    static final int WORK = 6;
    static final int PERSONAL = 7;
    static final int DB = 8;
    static final int CHANGE = 9;
    static final int LATEST = 10;
    static final int LOGIN = 11;
    static final int BURP = 12;
    static final int TRAFFIC = 13;
    static final int TRIAGE = 14;
    static final int STATUS = 15;
    /** The columns of the copied CSV: those of earlier versions, without the ones that are worked out here or come from Burp. */
    private static final List<Integer> COPIED = List.of(HOST, RISK, SCOPE, TYPE, STEALER, WORK, PERSONAL, DB, CHANGE, LATEST, LOGIN,
            STATUS);
    private static final String NO_DATE_NOTE = "Infostealer records and some sources carry no date, so an empty date does not"
            + " mean an old leak.";
    private static final DateTimeFormatter AT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);
    private static final List<String> COLUMNS = List.of("Host", "Start here", "Risk", "Scope", "Type", "Infostealer", "Work", "Host logins", "DB records",
            "Change", "Latest breach", "Login page", "Burp issues", "Traffic", "Triage", "Status");
    /** Hosts in scope first, then the start here band (P1 first), the highest risk and the host name. */
    private static final Comparator<Row> ORDER = (a, b) -> {
        int c = Boolean.compare(b.inScope(), a.inScope());
        if (c == 0) {
            c = Integer.compare(AttackOrder.rank(a.points()), AttackOrder.rank(b.points()));
        }
        if (c == 0) {
            c = b.risk().compareTo(a.risk());
        }
        return c != 0 ? c : a.result().host().compareTo(b.result().host());
    };

    /**
     * A host's row; risk, change, latest breach and the start here score are worked out once, when the row is made. The
     * score also depends on the day, so a row is made again when the breach turns old.
     */
    private record Row(HostResult result, boolean inScope, boolean seen, int burpIssues, @Nullable Boolean traffic, Risk risk,
            String change, String latest, long breachDay, int points, boolean recent, boolean stale) {

        static Row of(HostResult h, boolean inScope, boolean seen, int burpIssues, @Nullable Boolean traffic, long cutoff,
                boolean stale) {
            String latest = Objects.toString(h.latestBreach(), "");
            long day = AttackOrder.breachDay(latest);
            boolean recent = AttackOrder.recent(day, cutoff);
            return new Row(h, inScope, seen, burpIssues, traffic, h.risk(), h.changeText(), latest, day,
                    AttackOrder.points(h, recent), recent, stale);
        }
    }

    private final ResultStore store;
    private final Predicate<String> inScope;
    private final Clock clock;
    private volatile @Nullable String domain;
    private ResultsFilter filter = ResultsFilter.ALL;
    private RowQuery query = RowQuery.NONE;
    private List<Row> rows = List.of();
    private String summary = "";
    private String cardLine = "";
    private long leaksOutOfScope;
    private HostMarks marks = HostMarks.NONE;
    /** The host count of the domain the marks were last told about. */
    private int shownHosts = -1;
    private Optional<RestCheck> rest = Optional.empty();
    /**
     * Burp's scope per host. Asked inline on first use, unless {@link #scopeInBackground} was called: then it is swapped as a
     * whole when the background answer arrives, and a host without an answer counts as in scope until then.
     */
    private Map<String, Boolean> scope = new HashMap<>();
    private @Nullable Executor scopeWork;
    private Executor scopeResult = Runnable::run;
    private Runnable scopeShown = () -> { };
    /** The scope map is out of date: the next refresh asks again. */
    private boolean scopeStale;
    private boolean scopeBusy;
    /** Counts the changes of the set of shown hosts, for whoever fits column widths to them. */
    private long hostsVersion;
    private long hostsKey;
    /** The rows of the last refresh before the filter, and the filter that was applied to them. */
    private List<Row> built = List.of();
    private @Nullable ResultsFilter filterShown;
    private @Nullable RowQuery queryShown;
    /** Counts the answers swapped in. */
    private long scopeAnswers;
    /** The oldest epoch day whose breach gets the accent: the chosen breach period, 12 months without one. */
    private long accentCutoff;

    /** {@code inScope} takes a host name. */
    public ResultsTableModel(ResultStore store, Predicate<String> inScope) {
        this(store, inScope, Clock.systemUTC());
    }

    /** {@code clock} tells which breaches are recent. */
    public ResultsTableModel(ResultStore store, Predicate<String> inScope, Clock clock) {
        this.store = store;
        this.inScope = inScope;
        this.clock = clock;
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
        forgetScope();
        refresh();
    }

    public ResultsFilter filter() {
        return filter;
    }

    public void setFilter(ResultsFilter f) {
        filter = f;
        refresh();
    }

    public RowQuery query() {
        return query;
    }

    /** The search text, parsed; it narrows the rows together with the filter, and one that failed to parse narrows nothing. */
    public void setQuery(RowQuery q) {
        query = q;
        refresh();
    }

    /**
     * From now on Burp's scope is asked on {@code work}, never on the calling thread, once per domain and after each
     * {@link #forgetScope}. The answer reaches the model through {@code onEdt}; {@code shown} then redraws the table. A task
     * that ran on the calling thread itself delivers in place.
     */
    public void scopeInBackground(Executor work, Executor onEdt, Runnable shown) {
        scopeWork = work;
        scopeResult = onEdt;
        scopeShown = shown;
        scope = Map.of();
        scopeStale = true;
    }

    public void refresh() {
        LocalDate today = LocalDate.now(clock);
        long accentBefore = accentCutoff;
        String d = domain;
        List<HostResult> all = d == null ? List.of() : store.domain(d);
        if (d != null && all.size() != shownHosts) {
            shownHosts = all.size();
            marks.shown(d);
        }
        List<String> unknown = new ArrayList<>();
        List<Row> scoped = rowsOf(all, unknown, today);
        if (scopeWork != null && (scopeStale || !unknown.isEmpty())) {
            long before = scopeAnswers;
            askScope(all, unknown);
            // A task that ran in place has answered: the rows are made again, with its answer.
            if (scopeAnswers != before) {
                scoped = rowsOf(all, new ArrayList<>(), today);
            }
        }
        cardLine = d == null ? "" : cardText(d, all);
        // Rows that are all the same objects as before, under the same filter, give the same table.
        if (filter == filterShown && query == queryShown && sameRows(scoped, built)) {
            repaintIfAccentMoved(accentBefore);
            return;
        }
        built = scoped;
        filterShown = filter;
        queryShown = query;
        RowQuery q = query;
        long breachCutoff = AttackOrder.cutoffDay(today, filter.months());
        List<Row> next = scoped.stream().filter(r -> filter.keeps(r.result(), r.inScope(), r.burpIssues(), r.traffic(),
                r.breachDay(), breachCutoff, r.stale()) && q.matches(r.result(), r.inScope())).sorted(ORDER).toList();
        leaksOutOfScope = scoped.stream().filter(r -> !r.inScope() && r.result().hasLeaks()).count();
        summary = summary(all);
        rest = RestCheck.of(d, all, this::inScope);
        long key = next.size();
        for (Row r : next) {
            key += r.result().host().hashCode();
        }
        if (key != hostsKey) {
            hostsKey = key;
            hostsVersion++;
        }
        // An unchanged poll page must not reset the selection and the sort.
        if (!next.equals(rows)) {
            rows = next;
            fireTableDataChanged();
        } else {
            repaintIfAccentMoved(accentBefore);
        }
    }

    /** The accent period or the day moved: the same rows are drawn again, keeping selection and sort. */
    private void repaintIfAccentMoved(long before) {
        if (before != accentCutoff && !rows.isEmpty()) {
            fireTableRowsUpdated(0, rows.size() - 1);
        }
    }

    /** A row per host; a row whose values are the same as in the last build is that very object. */
    @SuppressWarnings("ReferenceEquality") // A store row is replaced, never changed: the same object is the same values.
    private List<Row> rowsOf(List<HostResult> all, List<String> unknown, LocalDate today) {
        List<Row> out = new ArrayList<>(all.size());
        long cutoff = AttackOrder.cutoffDay(today, AttackOrder.RECENT_MONTHS);
        Instant staleCutoff = clock.instant().minus(HostResult.STALE_AFTER);
        accentCutoff = AttackOrder.cutoffDay(today, filter.months() > 0 ? filter.months() : AttackOrder.RECENT_MONTHS);
        for (int i = 0; i < all.size(); i++) {
            HostResult r = all.get(i);
            String host = r.host();
            Boolean in = scope.get(host);
            if (in == null) {
                unknown.add(host);
                in = scopeWork != null || inScope(host);
            }
            boolean seen = store.seenInResponses(host);
            int burp = marks.burpIssues(host);
            Boolean traffic = marks.traffic(host);
            boolean stale = r.checkedBefore(staleCutoff);
            Row old = i < built.size() ? built.get(i) : null;
            out.add(old != null && old.result() == r && old.inScope() == in && old.seen() == seen && old.burpIssues() == burp
                    && Objects.equals(old.traffic(), traffic) && old.recent() == AttackOrder.recent(old.breachDay(), cutoff)
                    && old.stale() == stale ? old
                    : Row.of(r, in, seen, burp, traffic, cutoff, stale));
        }
        return out;
    }

    @SuppressWarnings("ReferenceEquality") // The rows are reused objects, see rowsOf.
    private static boolean sameRows(List<Row> a, List<Row> b) {
        if (a.size() != b.size()) {
            return false;
        }
        for (int i = 0; i < a.size(); i++) {
            if (a.get(i) != b.get(i)) {
                return false;
            }
        }
        return true;
    }

    /** Changes when the set of shown hosts does, not when only their values change. */
    long hostsVersion() {
        return hostsVersion;
    }

    /**
     * One background task at a time. After a scope change it asks every host of the domain; otherwise only the hosts without
     * an answer, merged into the map it had. The immutable map is built on the worker.
     */
    private void askScope(List<HostResult> all, List<String> unknown) {
        Executor work = scopeWork;
        if (work == null || scopeBusy) {
            return;
        }
        boolean full = scopeStale;
        scopeStale = false;
        if (all.isEmpty()) {
            return;
        }
        scopeBusy = true;
        List<String> hosts = full ? all.stream().map(HostResult::host).toList() : List.copyOf(unknown);
        Map<String, Boolean> base = full ? Map.of() : scope;
        Thread caller = Thread.currentThread();
        work.execute(() -> {
            Map<String, @Nullable Boolean> merged = new HashMap<>(base);
            Map<String, Boolean> answer = null;
            try {
                for (String h : hosts) {
                    merged.put(h, inScope.test(h));
                }
                answer = Map.copyOf(merged);
            } catch (RuntimeException e) {
                // The next refresh asks again.
            }
            Map<String, Boolean> done = answer;
            boolean inPlace = Thread.currentThread() == caller;
            Runnable deliver = () -> {
                scopeBusy = false;
                if (done == null && full) {
                    scopeStale = true;
                }
                if (done != null) {
                    scope = done;
                    scopeAnswers++;
                    if (!inPlace) {
                        scopeShown.run();
                    }
                }
            };
            if (inPlace) {
                deliver.run();
            } else {
                scopeResult.execute(deliver);
            }
        });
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

    /** The card's line, then the trend of the last checks and the top sources, each on a line of its own; "" when none. */
    private String cardText(String d, List<HostResult> all) {
        return Stream.of(store.card(d).map(c -> c.line(d)).orElse(""), store.history(d).trend(),
                SourceStats.line(SourceStats.top(all))).filter(l -> !l.isEmpty()).collect(Collectors.joining("\n"));
    }

    /** The domain's card from its last scan, with the trend and the top sources under it, or "" when there is nothing to say. */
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

    /** Burp's scope for the host, asked once until {@link #forgetScope}; the last answer while a new one is on its way. */
    public boolean inScope(String host) {
        Boolean v = scope.get(host);
        if (v != null) {
            return v;
        }
        if (scopeWork != null) {
            return true;
        }
        boolean in = inScope.test(host);
        scope.put(host, in);
        return in;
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
            case HOST, START, SCOPE, TYPE, CHANGE, LATEST, LOGIN, STATUS, TRAFFIC, TRIAGE -> String.class;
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
            case START -> AttackOrder.band(r.points());
            case RISK -> r.risk();
            case SCOPE -> r.inScope() ? "in" : "out";
            case TYPE -> h.typeLabel();
            case STEALER -> counted ? h.stealer() : "";
            case WORK -> counted ? h.work() : "";
            case PERSONAL -> counted ? h.personal() : "";
            case DB -> counted ? h.dbRecords() : "";
            case CHANGE -> r.change();
            case LATEST -> r.latest();
            case LOGIN -> h.login() == null ? "" : h.login().label();
            case STATUS -> r.seen() ? h.status().label() + " (seen in responses)" : h.status().label();
            case BURP -> r.burpIssues() < 0 ? "" : r.burpIssues();
            case TRAFFIC -> r.traffic() == null ? "" : r.traffic() ? "yes" : "no";
            case TRIAGE -> h.triage().status().label();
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

    /** The row's latest breach is within the period the breach filter chose, 12 months without that filter: it gets the accent. */
    public boolean freshBreach(int row) {
        return AttackOrder.recent(rows.get(row).breachDay(), accentCutoff);
    }

    /** The Latest breach cell's tooltip: the sources, if any, and why an empty date is no sign of an old leak. */
    public String latestText(int row) {
        String sources = sourcesText(row);
        return sources == null ? NO_DATE_NOTE : sources + " " + NO_DATE_NOTE;
    }

    /** Hosts of the rows the filters show, in table order. */
    public List<String> hosts() {
        return rows.stream().map(r -> r.result().host()).toList();
    }

    /** "P1: login page seen: FortiGate SSL VPN, 12 infostealer records" for the Start here cell's tooltip. */
    public String startText(int row) {
        Row r = rows.get(row);
        String reasons = AttackOrder.reasons(r.result(), r.recent());
        return AttackOrder.band(r.points()) + ": " + (reasons.isEmpty() ? "nothing in the results points here yet" : reasons)
                + (r.inScope() ? "" : ". Out of Burp's scope, so listed after the hosts in scope.");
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
        return previousText(rows.get(row).result());
    }

    /** The previous check's counts of a row, as the Change cell's tooltip words them; null when there is nothing to compare. */
    static @Nullable String previousText(HostResult h) {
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

    /** The Triage cell's tooltip: the row's note, or null without one. Never starts with "<html>". */
    public @Nullable String triageText(int row) {
        String note = rows.get(row).result().triage().note();
        return note.isEmpty() ? null : "Note: " + note;
    }

    /** Burp's scope changed: the next refresh asks Burp again. The rows keep their old values until the answer arrives. */
    public void forgetScope() {
        if (scopeWork == null) {
            scope.clear();
        } else {
            scopeStale = true;
        }
    }
}
