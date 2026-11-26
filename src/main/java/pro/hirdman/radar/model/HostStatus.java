package pro.hirdman.radar.model;

public enum HostStatus {
    /** Found as a subdomain, never checked. */
    FOUND("found", "Not checked yet"),
    CHECKED("leaks", "Checked (leaks found)"),
    CLEAN("clean", "Checked (nothing found)"),
    /** The account check did not run: counts are unknown, never shown as clean. */
    NOT_CHECKED("failed", "Check failed");

    private final String code;
    private final String label;

    HostStatus(String code, String label) {
        this.code = code;
        this.label = label;
    }

    /** The name in the JSON export; it stays when the label is reworded. */
    public String code() {
        return code;
    }

    public String label() {
        return label;
    }
}
