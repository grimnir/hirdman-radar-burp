package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.scanner.ReportFormat;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.model.HostNames;

/**
 * Burp's own HTML report of the issues this plugin made for some hosts, as Target > Issues > Report would write it with those
 * issues chosen. Professional only: the plugin gets no scanner in Community Edition. Call it off the event thread.
 */
public final class BurpReport {

    /** Burp's issues under any of the given site map roots. */
    private final Function<Set<String>, List<AuditIssue>> existing;
    private final BiConsumer<List<AuditIssue>, Path> generate;

    public BurpReport(MontoyaApi api) {
        this(roots -> BurpIssues.existing(api, roots, () -> false), (issues, path) -> api.scanner().generateReport(issues, ReportFormat.HTML, path));
    }

    BurpReport(Function<Set<String>, List<AuditIssue>> existing, BiConsumer<List<AuditIssue>, Path> generate) {
        this.existing = existing;
        this.generate = generate;
    }

    /** Writes the report of the plugin's issues on {@code hosts} to {@code path}; returns how many issues it holds, 0 with none written. */
    public int write(List<String> hosts, Path path) {
        Set<String> bases = hosts.stream().map(HostNames::normalize).flatMap(Optional::stream).map(IssuePlanner::baseUrl)
                .collect(Collectors.toSet());
        if (bases.isEmpty()) {
            return 0;
        }
        List<AuditIssue> mine = existing.apply(bases).stream().filter(i -> IssuePlanner.isRadar(i.name()) && bases.contains(base(i)))
                .toList();
        if (mine.isEmpty()) {
            return 0;
        }
        generate.accept(mine, path);
        return mine.size();
    }

    /** The https://host/ the plugin's issues are keyed by; an issue on another port or scheme matches no host. */
    private static String base(AuditIssue issue) {
        try {
            URI u = URI.create(issue.baseUrl());
            if (!"https".equalsIgnoreCase(u.getScheme()) || (u.getPort() != -1 && u.getPort() != 443)) {
                return "";
            }
            return HostNames.normalize(u.getHost()).map(IssuePlanner::baseUrl).orElse("");
        } catch (IllegalArgumentException | NullPointerException e) {
            return "";
        }
    }
}
