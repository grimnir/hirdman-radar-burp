package pro.hirdman.radar.jobs;

public enum JobKind {
    FIND_SUBDOMAINS("Find subdomains"),
    FIND_AND_CHECK("Find and check"),
    CHECK_HOSTS("Check hosts"),
    /** The server's last stored scan of a domain: one GET, nothing is checked and no hosts of the hourly limit are used. */
    SAVED_SCAN("Saved scan");

    private final String label;

    JobKind(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }
}
