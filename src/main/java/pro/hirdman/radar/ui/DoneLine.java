package pro.hirdman.radar.ui;

import static pro.hirdman.radar.ui.PlainText.plain;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.IntUnaryOperator;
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
import pro.hirdman.radar.model.HostStatus;

/**
 * The result of the last finished domain check or saved scan, kept above the Jobs strip until closed: a scan can take
 * minutes. After a domain check it offers up to three next steps as links: show the hosts with a login page and leaks, check
 * the hosts not checked yet, and find again after a source did not answer. A link only does what its button elsewhere does,
 * with the same questions; nothing is sent from here.
 */
final class DoneLine {

    final JPanel panel = new JPanel(new BorderLayout(8, 0));
    final JLabel label = plain(new JLabel());
    final JButton closeButton = PlainText.button("Close");
    /** After a saved scan: "Fresh check", or "Find and check" when there was none. */
    final JButton freshButton = PlainText.button("Fresh check");
    /** The next steps after a domain check. */
    final JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 0));
    private final Set<Long> seen = new HashSet<>();
    /** Show the domain's hosts with a login page and leaks. */
    Consumer<String> onShowLogins = d -> { };
    /** Check the domain's hosts not checked yet, the most important first, as the Rest panel's button does. */
    BiConsumer<String, Integer> onCheckImportant = (d, n) -> { };
    private @Nullable Link importantLink;
    /** Show the domain and tick Rescan; sends nothing. */
    Consumer<String> onRetry = d -> { };
    /** How many of this many hosts one check may send now; 0 while the limits are not known. */
    IntUnaryOperator allowed = n -> 0;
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
        JPanel text = new JPanel(new BorderLayout());
        text.setOpaque(false);
        actions.setOpaque(false);
        actions.setVisible(false);
        text.add(label, BorderLayout.CENTER);
        text.add(actions, BorderLayout.SOUTH);
        panel.add(text, BorderLayout.CENTER);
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
                offer(j.domain(), r, j.silentSources());
                freshButton.setVisible(false);
                panel.setVisible(true);
            } else if (j.kind() == JobKind.SAVED_SCAN) {
                // Nothing was checked: the line says so, and a real check is one click away.
                label.setText(j.status());
                offer(j.domain(), List.of(), 0);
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

    /** The links the finished check calls for, replacing the earlier ones. */
    private void offer(@Nullable String domain, List<HostResult> rows, int silent) {
        actions.removeAll();
        importantLink = null;
        if (domain != null) {
            long logins = rows.stream().filter(r -> r.hasLeaks() && r.login() != null).count();
            int notChecked = (int) rows.stream().filter(r -> r.status() == HostStatus.FOUND).count();
            if (logins > 0) {
                link(logins + (logins == 1 ? " with a login page" : " with login pages") + ": show", () -> onShowLogins.accept(domain),
                        "Shows the hosts of " + domain + " with leaks and a login page seen in traffic.");
            }
            // Only when every one of them fits what is left this hour; the Rest panel offers the rest.
            if (notChecked > 0 && allowed.applyAsInt(notChecked) >= notChecked) {
                importantLink = link(notChecked + " not checked: " + RestCheck.importantText(notChecked).toLowerCase(Locale.ROOT),
                        () -> onCheckImportant.accept(domain, notChecked),
                        "Sends the host names to the radar server, with the usual question when there are many.");
            }
            if (silent > 0) {
                link(silent + (silent == 1 ? " source didn't answer" : " sources didn't answer") + ": find again with Rescan",
                        () -> onRetry.accept(domain),
                        "Shows " + domain + " and ticks Rescan. The saved list of subdomains is reused; Rescan asks the sources again."
                                + " Nothing is sent until you start the search.");
            }
        }
        actions.setVisible(actions.getComponentCount() > 0);
        actions.revalidate();
        actions.repaint();
    }

    private Link link(String text, Runnable run, String tip) {
        Link l = new Link(text);
        l.setToolTipText(tip);
        l.addActionListener(e -> run.run());
        actions.add(l);
        return l;
    }

    /** A job for the hosts offered is queued: the link has done its work. */
    void importantQueued() {
        Link l = importantLink;
        if (l != null) {
            actions.remove(l);
            importantLink = null;
            actions.setVisible(actions.getComponentCount() > 0);
            actions.revalidate();
            actions.repaint();
        }
    }

    static String text(@Nullable String domain, long withLeaks, long hosts) {
        return "Done: " + domain + ", " + withLeaks + " of " + StatusText.count(hosts, "host") + " with leaks.";
    }
}
