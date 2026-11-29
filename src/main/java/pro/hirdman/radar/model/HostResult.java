package pro.hirdman.radar.model;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;

/**
 * One host row. Counts: stealer = stealer_count, work = hc_corp_found, personal = hc_origin_found,
 * dbRecords = db_email_count + db_url_count. {@code checkedAt} is null until the host is checked;
 * {@code sources} are the breach_sources of the last check; {@code login} is a login page seen in traffic, or null;
 * {@code replayed}: the server gave a saved result, checked at {@code checkedAt}, not a check just then;
 * {@code previous}: the counts of the counted check before, or null when not known (rows saved by older versions);
 * {@code wholeDomain}: dbRecords count the domain and all its subdomains (the root of a domain scan), not the host alone;
 * {@code priority}: how important the server finds the subdomain, 3 (mail, remote access) to 0 (the rest), or null when it did
 * not say; {@code triage}: the reviewer's status and note, kept across checks and never sent anywhere.
 */
public record HostResult(String host, String domain, HostStatus status, int stealer, int work, int personal,
        long dbRecords, List<Finding> findings, @Nullable Instant checkedAt, List<BreachSource> sources,
        @Nullable LoginPage login, boolean replayed, @Nullable Previous previous, boolean wholeDomain,
        @Nullable Integer priority, Triage triage) {

    /** Counts of an earlier check. A null {@code checkedAt} means there was none: every count is then 0. */
    public record Previous(int stealer, int work, int personal, long dbRecords, @Nullable Instant checkedAt,
            boolean wholeDomain) {

        /** The host had no counted check before. */
        public static final Previous FIRST = new Previous(0, 0, 0, 0, null);

        public Previous(int stealer, int work, int personal, long dbRecords, @Nullable Instant checkedAt) {
            this(stealer, work, personal, dbRecords, checkedAt, false);
        }

        public Previous {
            boolean known = checkedAt != null;
            stealer = known ? Math.max(0, stealer) : 0;
            work = known ? Math.max(0, work) : 0;
            personal = known ? Math.max(0, personal) : 0;
            dbRecords = known ? Math.max(0, dbRecords) : 0;
        }

        static Previous of(HostResult r) {
            return new Previous(r.stealer(), r.work(), r.personal(), r.dbRecords(), r.checkedAt(), r.wholeDomain());
        }

        public boolean first() {
            return checkedAt == null;
        }
    }

    /** The server sends the top 10; a project file is held to the same. */
    static final int MAX_SOURCES = 10;
    /** The contract has four kinds; more kinds would flood the issues and the project file. */
    static final int MAX_FINDINGS = 10;
    /** The server's highest priority: mail, remote access, identity. */
    public static final int MAX_PRIORITY = 3;
    /** Longest review line shown. */
    public static final int MAX_REVIEW = 200;
    /** A successful check this recent is not sent again unless asked. */
    public static final Duration FRESH_FOR = Duration.ofHours(24);
    /** A successful check older than this is stale: the numbers may have moved. */
    public static final Duration STALE_AFTER = Duration.ofDays(7);

    public HostResult {
        priority = priority != null && priority >= 0 && priority <= MAX_PRIORITY ? priority : null;
        triage = triage == null ? Triage.NONE : triage;
        // One finding per kind, so a server that repeats a kind cannot multiply the texts of a row.
        findings = Finding.onePerKind(findings).stream().limit(MAX_FINDINGS).toList();
        sources = sources == null ? List.of() : sources.stream()
                .filter(s -> s != null && s.name() != null && !s.name().isEmpty()).limit(MAX_SOURCES).toList();
    }

    public HostResult(String host, String domain, HostStatus status, int stealer, int work, int personal, long dbRecords,
            List<Finding> findings, @Nullable Instant checkedAt, List<BreachSource> sources, @Nullable LoginPage login,
            boolean replayed, @Nullable Previous previous, boolean wholeDomain, @Nullable Integer priority) {
        this(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, login, replayed, previous,
                wholeDomain, priority, Triage.NONE);
    }

    public HostResult(String host, String domain, HostStatus status, int stealer, int work, int personal, long dbRecords,
            List<Finding> findings, @Nullable Instant checkedAt, List<BreachSource> sources, @Nullable LoginPage login,
            boolean replayed, @Nullable Previous previous, boolean wholeDomain) {
        this(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, login, replayed, previous,
                wholeDomain, null);
    }

    public HostResult(String host, String domain, HostStatus status, int stealer, int work, int personal, long dbRecords,
            List<Finding> findings, @Nullable Instant checkedAt, List<BreachSource> sources, @Nullable LoginPage login,
            boolean replayed, @Nullable Previous previous) {
        this(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, login, replayed, previous,
                false);
    }

    public HostResult(String host, String domain, HostStatus status, int stealer, int work, int personal, long dbRecords,
            List<Finding> findings, @Nullable Instant checkedAt, List<BreachSource> sources, @Nullable LoginPage login,
            boolean replayed) {
        this(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, login, replayed, null);
    }

    public HostResult(String host, String domain, HostStatus status, int stealer, int work, int personal, long dbRecords,
            List<Finding> findings, @Nullable Instant checkedAt, List<BreachSource> sources, @Nullable LoginPage login) {
        this(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, login, false);
    }

    public HostResult(String host, String domain, HostStatus status, int stealer, int work, int personal, long dbRecords,
            List<Finding> findings, @Nullable Instant checkedAt, List<BreachSource> sources) {
        this(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, null);
    }

    public HostResult(String host, String domain, HostStatus status, int stealer, int work, int personal, long dbRecords,
            List<Finding> findings, @Nullable Instant checkedAt) {
        this(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, List.of());
    }

    public HostResult withLogin(@Nullable LoginPage page) {
        return new HostResult(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, page, replayed,
                previous, wholeDomain, priority, triage);
    }

    public HostResult withPrevious(@Nullable Previous p) {
        return new HostResult(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, login, replayed,
                p, wholeDomain, priority, triage);
    }

    public HostResult withPriority(@Nullable Integer p) {
        return new HostResult(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, login, replayed,
                previous, wholeDomain, p, triage);
    }

    public HostResult withTriage(Triage t) {
        return new HostResult(host, domain, status, stealer, work, personal, dbRecords, findings, checkedAt, sources, login, replayed,
                previous, wholeDomain, priority, t);
    }

    /** What the Type column says: "Remote access", "Business systems", "API/dev" or "Other"; empty when the server sent no priority. */
    public String typeLabel() {
        if (priority == null) {
            return "";
        }
        return switch (priority) {
            case 3 -> "Remote access";
            case 2 -> "Business systems";
            case 1 -> "API/dev";
            default -> "Other";
        };
    }

    /** A row without a successful check: no counts, no findings. */
    static HostResult withoutCounts(String host, String domain, HostStatus status, @Nullable Instant checkedAt) {
        return new HostResult(host, domain, status, 0, 0, 0, 0, List.of(), checkedAt);
    }

    /** The newest breach date among the sources (YYYY, YYYY-MM or YYYY-MM-DD), or null. */
    public @Nullable String latestBreach() {
        return sources.stream().map(BreachSource::date).filter(Objects::nonNull).max(Comparator.naturalOrder()).orElse(null);
    }

    /**
     * The server's one line on a full review for the most severe finding that has one, at most {@link #MAX_REVIEW}
     * characters, or null.
     */
    public @Nullable String review() {
        return findings.stream().map(f -> new Reviewed(Risk.ofSeverity(f.severity()), f.review()))
                .filter(r -> r.line() != null && !r.line().isEmpty()).max(Comparator.comparing(Reviewed::risk))
                .map(r -> cut(Objects.requireNonNull(r.line()))).orElse(null);
    }

    private record Reviewed(Risk risk, @Nullable String line) {
    }

    private static String cut(String s) {
        if (s.length() <= MAX_REVIEW) {
            return s;
        }
        int end = Character.isHighSurrogate(s.charAt(MAX_REVIEW - 1)) ? MAX_REVIEW - 1 : MAX_REVIEW;
        return s.substring(0, end).stripTrailing();
    }

    public Risk risk() {
        return Risk.of(findings);
    }

    public boolean hasLeaks() {
        return !findings.isEmpty();
    }

    /** The last check went through, with or without leaks. */
    public boolean checked() {
        return status == HostStatus.CHECKED || status == HostStatus.CLEAN;
    }

    /** "Infostealer +12, Host logins -1" against the previous check, "new" for a first check that counted leaks; "" otherwise. */
    public String changeText() {
        if (!checked() || previous == null) {
            return "";
        }
        if (previous.first()) {
            return newSinceLastCheck() ? "new" : "";
        }
        List<String> parts = new ArrayList<>();
        delta(parts, "Infostealer", stealer - (long) previous.stealer());
        delta(parts, "Work", work - (long) previous.work());
        delta(parts, "Host logins", personal - (long) previous.personal());
        if (comparableDb()) {
            delta(parts, "DB records", dbRecords - previous.dbRecords());
        }
        return String.join(", ", parts);
    }

    private static void delta(List<String> parts, String name, long d) {
        if (d != 0) {
            parts.add(name + " " + (d > 0 ? "+" : "") + d);
        }
    }

    /** A counted check with a count above the previous one; on a first check, any count above zero. */
    public boolean newSinceLastCheck() {
        return checked() && previous != null && (stealer > previous.stealer() || work > previous.work()
                || personal > previous.personal() || (comparableDb() && dbRecords > previous.dbRecords()));
    }

    /** DB records of a domain scan's root (whole domain) and of a host check (host alone) are not compared with each other. */
    private boolean comparableDb() {
        return previous != null && (previous.first() || previous.wholeDomain() == wholeDomain);
    }

    /** Checked successfully, and before {@code cutoff} ({@code now} minus {@link #STALE_AFTER}); a failed check is never stale. */
    public boolean checkedBefore(Instant cutoff) {
        return checked() && checkedAt != null && checkedAt.isBefore(cutoff);
    }

    /** Checked successfully within {@link #FRESH_FOR}; a failed or never-run check is never fresh. */
    public boolean freshAt(Instant now) {
        return checked() && checkedAt != null && checkedAt.isAfter(now.minus(FRESH_FOR));
    }
}
