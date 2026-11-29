package pro.hirdman.radar.ui;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.stream.Collectors;
import javax.swing.table.AbstractTableModel;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.export.ResultsSummary;
import pro.hirdman.radar.model.DomainCard;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;

/** One row per domain of the project, for the "All domains" entry of the domain list. Reads the store in {@link #refresh()}. */
public final class DomainsOverviewModel extends AbstractTableModel {

    /** The synthetic first entry of the domain list; it is never a domain of the store and never saved. */
    public static final String ALL = "All domains";

    static final int DOMAIN = 0;
    static final int HOSTS = 1;
    static final int LEAKS = 2;
    static final int HIGH = 3;
    static final int STEALER = 4;
    static final int UNCHECKED = 5;
    static final int LAST = 6;
    static final int RISK = 7;
    private static final List<String> COLUMNS = List.of("Domain", "Hosts", "With leaks", "High", "Infostealer", "Not checked",
            "Last check", "Domain risk");
    private static final DateTimeFormatter AT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);
    /** The most hosts with a high risk first, then the most with leaks, then the name. */
    private static final Comparator<Row> ORDER = Comparator.comparingInt(Row::high).reversed()
            .thenComparing(Comparator.comparingInt(Row::leaks).reversed()).thenComparing(Row::domain);

    private record Row(String domain, int hosts, int leaks, int high, long stealer, int unchecked, @Nullable Instant last,
            String risk) {

        static Row of(String domain, List<HostResult> rows, @Nullable DomainCard card) {
            Instant last = rows.stream().filter(HostResult::checked).map(HostResult::checkedAt).filter(Objects::nonNull)
                    .max(Comparator.naturalOrder()).orElse(null);
            String risk = card == null || card.risk() == null ? "" : capital(card.risk());
            return new Row(domain, rows.size(), (int) rows.stream().filter(HostResult::hasLeaks).count(),
                    (int) rows.stream().filter(r -> r.risk() == Risk.HIGH).count(),
                    rows.stream().filter(HostResult::checked).mapToLong(HostResult::stealer).sum(),
                    (int) rows.stream().filter(r -> !r.checked()).count(), last, risk);
        }

        private static String capital(String word) {
            return word.substring(0, 1).toUpperCase(Locale.ROOT) + word.substring(1);
        }
    }

    private final ResultStore store;
    private List<Row> rows = List.of();

    public DomainsOverviewModel(ResultStore store) {
        this.store = store;
    }

    /** Reads the store again; the table hears only when a row changed. */
    public void refresh() {
        List<Row> next = new ArrayList<>();
        for (String d : store.domains()) {
            next.add(Row.of(d, store.domain(d), store.card(d).orElse(null)));
        }
        next.sort(ORDER);
        if (!next.equals(rows)) {
            rows = next;
            fireTableDataChanged();
        }
    }

    public String domainAt(int row) {
        return rows.get(row).domain();
    }

    /** The per-domain Markdown summaries, in the order of the table, under one title; empty without domains. */
    public String summary(@Nullable String site, Instant now) {
        if (rows.isEmpty()) {
            return "";
        }
        return "# Hirdman Radar: all domains\n\n" + rows.stream()
                .map(r -> ResultsSummary.markdown(r.domain(), store.domain(r.domain()), site, now, store.history(r.domain())))
                .collect(Collectors.joining("\n"));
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
            case HOSTS, LEAKS, HIGH, UNCHECKED -> Integer.class;
            case STEALER -> Long.class;
            default -> String.class;
        };
    }

    @Override
    public Object getValueAt(int row, int column) {
        Row r = rows.get(row);
        return switch (column) {
            case DOMAIN -> r.domain();
            case HOSTS -> r.hosts();
            case LEAKS -> r.leaks();
            case HIGH -> r.high();
            case STEALER -> r.stealer();
            case UNCHECKED -> r.unchecked();
            case LAST -> r.last() == null ? "" : AT.format(r.last());
            case RISK -> r.risk();
            default -> throw new IndexOutOfBoundsException(column);
        };
    }
}
