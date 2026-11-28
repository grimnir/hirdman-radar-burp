package pro.hirdman.radar.ui;

import pro.hirdman.radar.config.Options;

/**
 * What the tab takes from Burp for its status line and settings links: where the plugin was installed from, a call that
 * opens Burp's settings window on the plugin's panel (the tab runs it on the EDT), and the diagnostics text.
 */
public record Shortcuts(boolean bapp, Runnable openSettings, Diagnose diagnose) {

    static final Shortcuts NONE = new Shortcuts(false, () -> { }, (o, tls, rows, jobs) -> "");

    /** The diagnostics block for the current options, Verify TLS, and the numbers of rows and jobs. */
    @FunctionalInterface
    public interface Diagnose {
        String text(Options options, boolean verifyTls, int rows, int jobs);
    }
}
