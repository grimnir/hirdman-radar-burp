package pro.hirdman.radar.ui;

import static pro.hirdman.radar.ui.PlainText.plain;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.jobs.Job;
import pro.hirdman.radar.jobs.JobKind;
import pro.hirdman.radar.jobs.JobState;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.HostResult;

/**
 * The result of the last finished domain check or saved scan, kept above the Jobs strip until closed: a scan can take
 * minutes.
 */
final class DoneLine {

    final JPanel panel = new JPanel(new BorderLayout(8, 0));
    final JLabel label = plain(new JLabel());
    final JButton closeButton = PlainText.button("Close");
    /** After a saved scan: "Fresh check", or "Find and check" when there was none. */
    final JButton freshButton = PlainText.button("Fresh check");
    private final Set<Long> seen = new HashSet<>();
    /** Gets the domain of the saved scan shown; set by the tab. */
    Consumer<String> onFresh = d -> { };
    private @Nullable String freshDomain;

    DoneLine() {
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttons.add(freshButton);
        buttons.add(closeButton);
        freshButton.setVisible(false);
        freshButton.addActionListener(e -> {
            String d = freshDomain;
            if (d != null) {
                onFresh.accept(d);
            }
        });
        panel.add(label, BorderLayout.CENTER);
        panel.add(buttons, BorderLayout.EAST);
        panel.setBorder(BorderFactory.createEmptyBorder(0, 6, 0, 0));
        panel.setVisible(false);
        closeButton.addActionListener(e -> panel.setVisible(false));
    }

    /** Shows a domain check or saved scan that has finished since the last call; {@code rows} gives a domain's rows. */
    void show(List<Job> jobs, Function<String, List<HostResult>> rows) {
        for (Job j : jobs) {
            boolean domainJob = j.kind() == JobKind.FIND_AND_CHECK || j.kind() == JobKind.SAVED_SCAN;
            if (!domainJob || j.state() != JobState.DONE || !seen.add(j.id())) {
                continue;
            }
            if (j.kind() == JobKind.FIND_AND_CHECK) {
                List<HostResult> r = rows.apply(j.domain());
                label.setText(text(j.domain(), r.stream().filter(HostResult::hasLeaks).count(), r.size()));
                freshButton.setVisible(false);
                panel.setVisible(true);
            } else if (j.kind() == JobKind.SAVED_SCAN) {
                // Nothing was checked: the line says so, and a real check is one click away.
                label.setText(j.status());
                freshDomain = j.domain();
                freshButton.setText(StatusText.isNoSavedScan(j.status()) ? "Find and check" : "Fresh check");
                freshButton.setToolTipText("Check " + j.domain() + " now. Sends the domain name to the radar server. Hosts checked in the"
                        + " last 24 h are not sent again, so rows from a saved scan under a day old stay and only new or"
                        + " failed subdomains are checked. Tick Rescan and use Find and check to scan again.");
                freshButton.setVisible(true);
                panel.setVisible(true);
            }
        }
    }

    static String text(@Nullable String domain, long withLeaks, long hosts) {
        return "Done: " + domain + ", " + withLeaks + " of " + StatusText.count(hosts, "host") + " with leaks.";
    }
}
