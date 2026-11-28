package pro.hirdman.radar.burp;

import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.ui.HostMarks;

/**
 * The table's view of what Burp knows: Burp issues from {@link BurpFindings} (Professional only) and the traffic flag from
 * {@link HostTraffic} (not in a copy that backs off). A part that is missing leaves its column blank.
 */
public final class BurpMarks implements HostMarks {

    private final @Nullable BurpFindings findings;
    private final @Nullable HostTraffic traffic;

    public BurpMarks(@Nullable BurpFindings findings, @Nullable HostTraffic traffic) {
        this.findings = findings;
        this.traffic = traffic;
    }

    @Override
    public boolean hasBurpIssues() {
        return findings != null;
    }

    @Override
    public int burpIssues(String host) {
        return findings == null ? -1 : findings.count(host);
    }

    @Override
    public @Nullable Boolean traffic(String host) {
        return traffic == null ? null : traffic.traffic(host);
    }

    @Override
    public void shown(String domain) {
        if (findings != null) {
            findings.shown(domain);
        }
    }
}
