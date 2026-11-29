package pro.hirdman.radar.export;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.DomainHistory;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.SourceStats;

/** A domain's results as a short Markdown block to paste into a report: totals, hosts with leaks, the notes. */
public final class ResultsSummary {

    private static final String PARTIAL = ResultsExport.NOTE + " Partial check: about a third of a full HIRDMAN review.";
    private static final String FULL_REVIEW = "A full review shows which accounts and devices are affected and whether the "
            + "passwords still work.";
    static final String NOTES = PARTIAL + " " + FULL_REVIEW;
    /** A public service's host counts its users' logins, not the company's. */
    static final String HOST_LOGINS = "Host logins are credentials for a site on the host, whoever they belong to: for a public"
            + " service, its users.";
    /** Note under the table when a row's DB records count a whole domain. */
    static final String WHOLE_DOMAIN = "DB records marked (whole domain) count the domain and all its subdomains, so they are"
            + " not comparable with the DB records of a single host.";
    private static final DateTimeFormatter DAY = DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneOffset.UTC);

    private ResultsSummary() {
    }

    /** What changed since the previous check, only when some host was checked before: a first scan is all new. */
    private static void changes(StringBuilder b, List<HostResult> rows) {
        if (rows.stream().noneMatch(r -> r.checked() && r.previous() != null && !r.previous().first())) {
            return;
        }
        List<HostResult> changed = rows.stream().filter(r -> !r.changeText().isEmpty())
                .sorted(Comparator.comparing(HostResult::host)).toList();
        if (changed.isEmpty()) {
            b.append("Since the previous check: no changes in the counts.\n\n");
            return;
        }
        b.append("Since the previous check:\n\n");
        for (HostResult r : changed) {
            boolean first = r.previous() != null && r.previous().first();
            b.append("- ").append(r.host()).append(": ").append(first ? "new (first check)" : r.changeText())
                    .append('\n');
        }
        b.append('\n');
    }

    /** " Checks run 2026-11-01 to 2026-11-17 (UTC). 2 hosts were last checked more than 7 days ago.", or "" without a check. */
    private static String checkDates(List<HostResult> rows, Instant now) {
        Instant first = null;
        Instant last = null;
        for (HostResult r : rows) {
            Instant at = r.checkedAt();
            if (r.checked() && at != null) {
                first = first == null || at.isBefore(first) ? at : first;
                last = last == null || at.isAfter(last) ? at : last;
            }
        }
        if (first == null) {
            return "";
        }
        String days = DAY.format(first).equals(DAY.format(last)) ? DAY.format(first) : DAY.format(first) + " to " + DAY.format(last);
        Instant cutoff = now.minus(HostResult.STALE_AFTER);
        long stale = rows.stream().filter(r -> r.checkedBefore(cutoff)).count();
        return " Checks run " + days + " (UTC)." + (stale == 0 ? ""
                : " " + StatusText.count(stale, "host") + (stale == 1 ? " was" : " were") + " last checked more than 7 days ago.");
    }

    /** Host names are checked names and the cells are numbers and dates; source names from the server are escaped. */
    public static String markdown(String domain, List<HostResult> rows, @Nullable String site, Instant now) {
        return markdown(domain, rows, site, now, DomainHistory.EMPTY);
    }

    /** With a line on how the totals moved over the domain's last checks, and one on the sources most hosts name. */
    public static String markdown(String domain, List<HostResult> rows, @Nullable String site, Instant now,
            DomainHistory history) {
        long notCheckedYet = rows.stream().filter(r -> r.status() == HostStatus.FOUND).count();
        long failed = rows.stream().filter(r -> r.status() == HostStatus.NOT_CHECKED).count();
        List<HostResult> leaks = rows.stream().filter(HostResult::hasLeaks)
                .sorted(Comparator.comparing(HostResult::risk).reversed().thenComparing(HostResult::host)).toList();
        StringBuilder b = new StringBuilder("## Hirdman Radar: ").append(domain).append("\n\n")
                .append(StatusText.summary(rows.size(), leaks.size(), notCheckedYet, failed))
                .append(". Hirdman Radar summary, ").append(DAY.format(now)).append(" (UTC).").append(checkDates(rows, now))
                .append("\n\n");
        if (leaks.isEmpty()) {
            b.append("No leaks were counted for the checked hosts.\n\n");
        } else {
            b.append("| Host | Risk | Infostealer | Work | Host logins | DB records | Latest breach |\n|---|---|---|---|---|---|---|\n");
            for (HostResult r : leaks) {
                b.append("| ").append(r.host()).append(" | ").append(r.risk().label()).append(" | ").append(r.stealer())
                        .append(" | ").append(r.work()).append(" | ").append(r.personal()).append(" | ").append(r.dbRecords())
                        .append(r.wholeDomain() ? " (whole domain)" : "").append(" | ").append(Objects.toString(r.latestBreach(), "")).append(" |\n");
            }
            b.append('\n').append(HOST_LOGINS).append("\n\n");
            if (leaks.stream().anyMatch(HostResult::wholeDomain)) {
                b.append(WHOLE_DOMAIN).append("\n\n");
            }
        }
        changes(b, rows);
        String trend = history.trend();
        if (!trend.isEmpty()) {
            b.append(trend).append("\n\n");
        }
        String sources = SourceStats.line(SourceStats.top(rows), Markdown::escape);
        if (!sources.isEmpty()) {
            b.append(sources).append("\n\n");
        }
        // One review line for the document: the server's, from the most severe host, or the built-in sentence.
        String review = leaks.stream().map(HostResult::review).filter(Objects::nonNull).findFirst().orElse(FULL_REVIEW);
        b.append(PARTIAL).append(' ').append(review).append('\n');
        IssuePlanner.siteUrl(domain, site).ifPresent(url ->
                b.append("\nLatest scan of ").append(domain).append(" and its subdomains: ").append(url).append('\n'));
        return b.toString();
    }
}
