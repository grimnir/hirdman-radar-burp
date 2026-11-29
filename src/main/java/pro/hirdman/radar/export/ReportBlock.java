package pro.hirdman.radar.export;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.Risk;

/**
 * One host as a block of plain Markdown for a report tool: no HTML, counts only. The reviewer's triage note and status are
 * never part of it.
 */
public final class ReportBlock {

    /** Also the notice of each JSON Lines record. */
    static final String COUNTS_ONLY = "Counts only, records not verified";
    private static final DateTimeFormatter AT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneOffset.UTC);

    private ReportBlock() {
    }

    /** The blocks of the hosts, a blank line between; "" for none. */
    public static String of(List<HostResult> rows, @Nullable String site) {
        return rows.stream().map(r -> of(r, site)).collect(Collectors.joining("\n"));
    }

    public static String of(HostResult r, @Nullable String site) {
        List<String> lines = new ArrayList<>();
        switch (r.status()) {
            case FOUND -> lines.add("Not checked yet");
            case NOT_CHECKED -> lines.add("Could not be checked" + (r.checkedAt() == null ? "" : ", last tried " + AT.format(r.checkedAt()) + " UTC"));
            case CHECKED, CLEAN -> counted(r, lines);
        }
        lines.add(COUNTS_ONLY);
        IssuePlanner.siteUrl(r.domain(), site).ifPresent(url ->
                lines.add("Latest scan of " + Markdown.escape(r.domain()) + " and its subdomains: " + url));
        return "### " + Markdown.escape(r.host()) + "\n\n" + lines.stream().map(l -> "- " + l + "\n").collect(Collectors.joining());
    }

    private static void counted(HostResult r, List<String> lines) {
        if (!r.hasLeaks()) {
            lines.add("No leaks counted");
        } else if (r.risk() != Risk.NONE) {
            lines.add("Risk: " + r.risk().label());
        }
        lines.add("Infostealer: " + r.stealer() + ". Work: " + r.work() + ". Host logins: " + r.personal() + ". DB records: "
                + r.dbRecords() + (r.wholeDomain() ? " (whole domain)" : "") + ".");
        if (r.latestBreach() != null) {
            lines.add("Latest known breach: " + Markdown.escape(r.latestBreach()));
        }
        if (r.hasLeaks()) {
            lines.add("Findings: " + r.findings().stream().sorted(Comparator.comparing((Finding f) -> Risk.ofSeverity(f.severity())).reversed())
                    .map(ReportBlock::finding).collect(Collectors.joining("; ")));
        }
        if (!r.sources().isEmpty()) {
            lines.add("Breach sources: " + r.sources().stream().map(ReportBlock::source).collect(Collectors.joining("; ")));
        }
        if (r.login() != null) {
            lines.add("Login page seen in traffic: " + Markdown.escape(r.login().label()) + " at " + Markdown.escape(r.login().path()));
        }
        if (r.checkedAt() != null) {
            lines.add("Checked " + AT.format(r.checkedAt()) + " UTC" + (r.replayed() ? " (saved result)" : ""));
        }
    }

    private static String finding(Finding f) {
        Risk risk = Risk.ofSeverity(f.severity());
        String name = Markdown.escape(f.name() == null ? "" : f.name());
        return risk == Risk.NONE ? name : risk.label() + ": " + name;
    }

    private static String source(BreachSource s) {
        return Markdown.escape(s.name() == null ? "" : s.name()) + (s.date() == null ? "" : " (" + Markdown.escape(s.date()) + ")") + ": "
                + s.count();
    }
}
