package pro.hirdman.radar.ui;

/** What the tab takes from Burp for its status line: where the plugin was installed from. */
public record Shortcuts(boolean bapp) {

    static final Shortcuts NONE = new Shortcuts(false);
}
