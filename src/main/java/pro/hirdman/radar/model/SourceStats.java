package pro.hirdman.radar.model;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.BreachSource;

/** Where a domain's leaks come from, counted from the rows' breach sources; nothing is stored. */
public final class SourceStats {

    public static final int TOP = 10;
    static final String CAVEAT = "One record may count for several hosts.";

    private SourceStats() {
    }

    /** One source: how many hosts name it and the sum of the records those hosts count. */
    public record Top(String name, @Nullable String date, int hosts, long records) {
    }

    private record Key(String name, @Nullable String date) {
    }

    public static List<Top> top(List<HostResult> rows) {
        return top(rows, TOP);
    }

    /** The sources most hosts name, then those with the most records; a source is a name with its date. */
    public static List<Top> top(List<HostResult> rows, int limit) {
        Map<Key, long[]> by = new LinkedHashMap<>();
        for (HostResult r : rows) {
            for (BreachSource s : r.sources()) {
                long[] t = by.computeIfAbsent(new Key(Objects.requireNonNullElse(s.name(), ""), s.date()), k -> new long[2]);
                t[0]++;
                t[1] += Math.max(0, s.count());
            }
        }
        return by.entrySet().stream()
                .map(e -> new Top(e.getKey().name(), e.getKey().date(), (int) e.getValue()[0], e.getValue()[1]))
                .sorted(Comparator.comparingInt(Top::hosts).reversed().thenComparing(Comparator.comparingLong(Top::records).reversed())
                        .thenComparing(Top::name).thenComparing(t -> t.date() == null ? "" : t.date()))
                .limit(limit).toList();
    }

    /** "Top sources: Stealer Logs (2024-03): 2 hosts, 17 records; ... One record may count for several hosts."; "" for none. */
    public static String line(List<Top> top) {
        return line(top, UnaryOperator.identity());
    }

    /** As {@link #line(List)}, with each source name and date passed through {@code text}, as for a Markdown report. */
    public static String line(List<Top> top, UnaryOperator<String> text) {
        if (top.isEmpty()) {
            return "";
        }
        return "Top sources: " + top.stream().map(t -> part(t, text)).collect(Collectors.joining("; ")) + ". " + CAVEAT;
    }

    private static String part(Top t, UnaryOperator<String> text) {
        return text.apply(t.name()) + (t.date() == null ? "" : " (" + text.apply(t.date()) + ")") + ": " + t.hosts() + (t.hosts() == 1 ? " host, " : " hosts, ")
                + t.records() + (t.records() == 1 ? " record" : " records");
    }
}
