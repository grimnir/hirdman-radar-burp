package pro.hirdman.radar.model;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.function.ToLongFunction;
import java.util.stream.Collectors;

/**
 * The totals of a domain after each of its finished checks, the last {@link #MAX} of them: numbers and dates only. It lets a
 * report say "Infostealer 4 → 9 → 12" instead of the last change alone.
 */
public record DomainHistory(List<Entry> entries) {

    public static final int MAX = 20;
    /** The trend names this many of the latest checks. */
    static final int SHOWN = 6;
    public static final DomainHistory EMPTY = new DomainHistory(List.of());
    private static final DateTimeFormatter DAY = DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneOffset.UTC);
    private static final String ARROW = " → ";

    /** One check: when, hosts checked, hosts with leaks, hosts at High risk, and the sums of the counts. */
    public record Entry(Instant at, int hosts, int leaks, int high, long stealer, long work, long personal, long dbRecords) {

        public Entry {
            hosts = Math.max(0, hosts);
            leaks = Math.max(0, leaks);
            high = Math.max(0, high);
            stealer = Math.max(0, stealer);
            work = Math.max(0, work);
            personal = Math.max(0, personal);
            dbRecords = Math.max(0, dbRecords);
        }

        boolean sameNumbers(Entry o) {
            return hosts == o.hosts && leaks == o.leaks && high == o.high && stealer == o.stealer && work == o.work
                    && personal == o.personal && dbRecords == o.dbRecords;
        }
    }

    public DomainHistory {
        entries = List.copyOf(entries.size() > MAX ? entries.subList(entries.size() - MAX, entries.size()) : entries);
    }

    /**
     * The totals of the checked rows. The DB records are those of a checked whole-domain row (the root of a domain scan), which
     * already count every subdomain; without one, the sum over the hosts.
     */
    public static Entry entryOf(List<HostResult> rows, Instant at) {
        List<HostResult> checked = rows.stream().filter(HostResult::checked).toList();
        return new Entry(at, checked.size(), (int) checked.stream().filter(HostResult::hasLeaks).count(),
                (int) checked.stream().filter(r -> r.risk() == Risk.HIGH).count(), sum(checked, HostResult::stealer),
                sum(checked, HostResult::work), sum(checked, HostResult::personal),
                checked.stream().filter(HostResult::wholeDomain).mapToLong(HostResult::dbRecords).max()
                        .orElseGet(() -> sum(checked, HostResult::dbRecords)));
    }

    private static long sum(List<HostResult> rows, ToLongFunction<HostResult> f) {
        return rows.stream().mapToLong(f).sum();
    }

    /** With the entry added; numbers equal to the last entry's only move its date. */
    public DomainHistory with(Entry e) {
        List<Entry> next = new ArrayList<>(entries);
        if (!next.isEmpty() && next.get(next.size() - 1).sameNumbers(e)) {
            next.set(next.size() - 1, e);
        } else {
            next.add(e);
        }
        return new DomainHistory(next);
    }

    /** This history with {@code newer} after it. */
    public DomainHistory then(DomainHistory newer) {
        DomainHistory h = this;
        for (Entry e : newer.entries) {
            h = h.with(e);
        }
        return h;
    }

    public boolean isEmpty() {
        return entries.isEmpty();
    }

    /**
     * "Trend over 3 checks, 2026-08-01 to 2026-11-01 (UTC): Infostealer 4 → 9 → 12, Work ...", or "" before a second check.
     */
    public String trend() {
        if (entries.size() < 2) {
            return "";
        }
        List<Entry> shown = entries.subList(Math.max(0, entries.size() - SHOWN), entries.size());
        String span = DAY.format(shown.get(0).at()) + " to " + DAY.format(shown.get(shown.size() - 1).at());
        String over = shown.size() < entries.size() ? "the last " + shown.size() + " of " + entries.size() : shown.size() + "";
        return "Trend over " + over + " checks, " + span + " (UTC): " + String.join(", ", series("Infostealer", shown, Entry::stealer),
                series("Work", shown, Entry::work), series("Host logins", shown, Entry::personal),
                series("DB records", shown, Entry::dbRecords)) + ".";
    }

    private static String series(String name, List<Entry> shown, ToLongFunction<Entry> f) {
        return name + " " + shown.stream().map(e -> String.valueOf(f.applyAsLong(e))).collect(Collectors.joining(ARROW));
    }
}
