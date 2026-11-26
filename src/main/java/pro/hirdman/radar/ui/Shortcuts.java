package pro.hirdman.radar.ui;

/**
 * What the tab takes from Burp for its status line and settings links: where the plugin was installed from, and a call
 * that opens Burp's settings window on the plugin's panel (the tab runs it on the EDT).
 */
public record Shortcuts(boolean bapp, Runnable openSettings) {

    static final Shortcuts NONE = new Shortcuts(false, () -> { });
}
