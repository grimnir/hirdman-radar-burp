package pro.hirdman.radar.ui;

import static pro.hirdman.radar.ui.PlainText.plain;

import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.jobs.Job;
import pro.hirdman.radar.jobs.JobKind;
import pro.hirdman.radar.jobs.JobQueue;
import pro.hirdman.radar.jobs.JobState;
import pro.hirdman.radar.jobs.StatusText;

/** The Jobs strip: one row per job with its kind, subject, status and the buttons its state allows. */
public final class JobsPanel extends JPanel {

    static final String REMOVE_FINISHED = "Remove finished";
    private static final int TIP_HOSTS = 20;

    private final JobQueue queue;
    private final Runnable openSettings;
    private final List<Row> rows = new ArrayList<>();
    private final JButton removeFinished = PlainText.button(REMOVE_FINISHED);
    private boolean removeFinishedShown;

    /** {@code openSettings} opens Burp's settings window; a job that sends the user there gets a button for it. */
    public JobsPanel(JobQueue queue, Runnable openSettings) {
        super(new GridBagLayout());
        this.queue = queue;
        this.openSettings = openSettings;
        removeFinished.addActionListener(e -> queue.removeFinished());
    }

    public boolean hasJobs() {
        return !rows.isEmpty();
    }

    /**
     * Updates rows in place while the job list is the same, so focus stays on a button; rebuilds when it changes. True when
     * something was redrawn: a rebuild, or a row whose text or buttons changed.
     */
    public boolean show(List<Job> jobs) {
        // One finished job already has its own Remove button.
        boolean manyFinished = jobs.stream().filter(j -> j.state().finished()).count() > 1;
        boolean same = manyFinished == removeFinishedShown && jobs.size() == rows.size();
        for (int i = 0; same && i < jobs.size(); i++) {
            same = rows.get(i).job == jobs.get(i);
        }
        if (!same) {
            removeAll();
            rows.clear();
            for (int i = 0; i < jobs.size(); i++) {
                Row row = new Row(jobs.get(i));
                row.addTo(this, i);
                rows.add(row);
            }
            if (manyFinished) {
                add(removeFinished, cell(3, jobs.size(), 0));
            }
            removeFinishedShown = manyFinished;
        }
        boolean changed = !same;
        for (Row row : rows) {
            changed |= row.update();
        }
        if (changed) {
            revalidate();
            repaint();
        }
        return changed;
    }

    private final class Row {

        final Job job;
        final JLabel kind = plain(new JLabel());
        final JLabel label = plain(new JLabel());
        final JLabel status = plain(new JLabel());
        final JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        @Nullable JobState shownState;
        boolean shownSettings;

        Row(Job job) {
            this.job = job;
            PlainText.tip(label, hostsTip(job));
            buttons.setOpaque(false);
            // A long server reason shrinks instead of pushing the buttons out of view.
            status.setMinimumSize(new Dimension(0, status.getMinimumSize().height));
        }

        void addTo(JPanel p, int y) {
            p.add(kind, cell(0, y, 0));
            p.add(label, cell(1, y, 0));
            p.add(status, cell(2, y, 1));
            p.add(buttons, cell(3, y, 0));
        }

        /** True when a text or the buttons changed. */
        boolean update() {
            boolean changed = set(kind, job.kind().label());
            changed |= set(label, job.label());
            boolean statusChanged = set(status, job.status());
            if (statusChanged) {
                PlainText.tip(status, job.status());
            }
            changed |= statusChanged;
            JobState state = job.state();
            boolean settings = StatusText.namesSettings(job.status());
            if (state == shownState && settings == shownSettings) {
                return changed;
            }
            shownState = state;
            shownSettings = settings;
            buttons.removeAll();
            if (settings) {
                buttons.add(Link.settings(openSettings));
            }
            switch (state) {
                case WAITING, RUNNING -> button("Cancel", queue::cancel);
                case RETRYING -> {
                    button("Retry now", queue::retryNow);
                    button("Stop", queue::cancel);
                }
                case FAILED -> {
                    button("Retry", queue::retry);
                    button("Remove", queue::remove);
                }
                case DONE, CANCELLED -> button("Remove", queue::remove);
            }
            return true;
        }

        private static boolean set(JLabel l, @Nullable String text) {
            if (Objects.equals(text, l.getText())) {
                return false;
            }
            l.setText(text);
            return true;
        }

        private void button(String text, Consumer<Job> action) {
            JButton b = PlainText.button(text);
            b.addActionListener(e -> action.accept(job));
            buttons.add(b);
        }
    }

    /** The first 20 hosts of a host check; null for a domain job, whose label is the domain. */
    private static @Nullable String hostsTip(Job job) {
        if (job.kind() != JobKind.CHECK_HOSTS) {
            return null;
        }
        List<String> hosts = job.hosts();
        String shown = String.join(", ", hosts.subList(0, Math.min(TIP_HOSTS, hosts.size())));
        return hosts.size() > TIP_HOSTS ? shown + " and " + (hosts.size() - TIP_HOSTS) + " more" : shown;
    }

    private static GridBagConstraints cell(int x, int y, double weight) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = x;
        c.gridy = y;
        c.weightx = weight;
        c.anchor = GridBagConstraints.WEST;
        c.fill = weight > 0 ? GridBagConstraints.HORIZONTAL : GridBagConstraints.NONE;
        c.insets = new Insets(1, 6, 1, 6);
        return c;
    }
}
