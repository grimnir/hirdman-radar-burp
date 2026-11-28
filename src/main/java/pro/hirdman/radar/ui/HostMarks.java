package pro.hirdman.radar.ui;

import org.jspecify.annotations.Nullable;

/**
 * What Burp knows about the hosts of the table, worked out in memory and never saved or exported: the Burp issues column and
 * the Traffic column. Reads are cheap and lock-free, so the table asks on every refresh.
 */
public interface HostMarks {

    /** Nothing known: no Burp issues (Community Edition) and no traffic flags. */
    HostMarks NONE = new HostMarks() {
        @Override
        public boolean hasBurpIssues() {
            return false;
        }

        @Override
        public int burpIssues(String host) {
            return -1;
        }

        @Override
        public @Nullable Boolean traffic(String host) {
            return null;
        }

        @Override
        public void shown(String domain) {
            // Nothing to read.
        }
    };

    /** Whether Burp has issues to count: Professional only. */
    boolean hasBurpIssues();

    /** Issues of Medium severity or higher in Burp for the host, not the plugin's own; -1 while not known. */
    int burpIssues(String host);

    /** Whether Burp has traffic for the host; null while not known. */
    @Nullable Boolean traffic(String host);

    /** The domain is on screen with new hosts: its Burp issues are read in the background. */
    void shown(String domain);
}
