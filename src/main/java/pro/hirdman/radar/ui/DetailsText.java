package pro.hirdman.radar.ui;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.issues.IssueHtml;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.Risk;

/**
 * Everything the tab knows about one host as plain text for the details panel: the editor's lines, the breach sources with
 * their dates, the previous check, the server's detail and remediation, the triage note and the review line. Server text is
 * made plain by {@link IssueHtml#plain} and is only ever put in a text area, never rendered as HTML.
 */
final class DetailsText {

    private DetailsText() {
    }

    static String of(HostResult r) {
        return of(r, Instant.now());
    }

    /** {@code now} dates a saved result the server gave instead of a new check. */
    static String of(HostResult r, Instant now) {
        StringBuilder b = new StringBuilder(String.join("\n", HostView.lines(r, now)));
        if (!r.sources().isEmpty()) {
            b.append("\n\nBreach sources\n");
            int width = r.sources().stream().mapToInt(s -> oneLine(s.name()).length()).max().orElse(0);
            b.append(String.format("%-" + width + "s  %8s  %s", "Source", "Records", "Date"));
            for (BreachSource s : r.sources()) {
                b.append('\n').append(String.format("%-" + width + "s  %8d  %s", oneLine(s.name()), s.count(),
                        Objects.requireNonNullElse(s.date(), "no date")));
            }
        }
        String previous = ResultsTableModel.previousText(r);
        if (previous != null) {
            b.append("\n\n").append(previous);
        }
        List<String> findings = findings(r);
        if (!findings.isEmpty()) {
            b.append("\n\nServer findings\n").append(String.join("\n\n", findings));
        }
        b.append("\n\nTriage: ").append(r.triage().status().label());
        if (!r.triage().note().isEmpty()) {
            b.append("\nNote: ").append(r.triage().note());
        }
        String review = r.review();
        if (review != null) {
            b.append("\n\nReview: ").append(review);
        }
        return b.toString();
    }

    /** Each finding with a detail or a remediation, most severe first. */
    private static List<String> findings(HostResult r) {
        List<String> out = new ArrayList<>();
        for (Finding f : r.findings().stream()
                .sorted(Comparator.comparing((Finding f) -> Risk.ofSeverity(f.severity())).reversed()).toList()) {
            String detail = IssueHtml.plain(f.detail());
            String fix = IssueHtml.plain(f.remediation());
            if (detail.isEmpty() && fix.isEmpty()) {
                continue;
            }
            Risk risk = Risk.ofSeverity(f.severity());
            List<String> lines = new ArrayList<>();
            lines.add((risk == Risk.NONE ? "" : risk.label() + ": ") + oneLine(f.name()));
            if (!detail.isEmpty()) {
                lines.add("Detail: " + detail);
            }
            if (!fix.isEmpty()) {
                lines.add("Remediation: " + fix);
            }
            out.add(String.join("\n", lines));
        }
        return out;
    }

    /** A name from the server on one line: runs of control characters and spaces become one space. */
    private static String oneLine(@Nullable String s) {
        if (s == null) {
            return "";
        }
        return s.codePoints().mapToObj(c -> Character.isISOControl(c) || Character.isWhitespace(c) ? " "
                : new String(Character.toChars(c))).collect(Collectors.joining()).replaceAll(" {2,}", " ").trim();
    }
}
