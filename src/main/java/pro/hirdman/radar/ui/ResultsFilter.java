package pro.hirdman.radar.ui;

import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;

/** The "Show" chooser above the results table. */
public enum ResultsFilter {
    ALL("All"),
    WITH_LEAKS("With leaks"),
    LOGIN_WITH_LEAKS("Login page + leaks"),
    NEW_SINCE_LAST_CHECK("New since last check"),
    NOT_CHECKED_YET("Not checked yet"),
    FAILED("Check failed"),
    IN_SCOPE("In scope"),
    BURP_FINDINGS("Leaks + Burp findings"),
    NO_TRAFFIC("Leaks, no traffic yet");

    private final String label;

    ResultsFilter(String label) {
        this.label = label;
    }

    /** {@code burpIssues} is -1 and {@code traffic} null while not known; the filters that need them keep known hosts only. */
    boolean keeps(HostResult r, boolean inScope, int burpIssues, @Nullable Boolean traffic) {
        return switch (this) {
            case ALL -> true;
            case WITH_LEAKS -> r.hasLeaks();
            case LOGIN_WITH_LEAKS -> r.login() != null && r.hasLeaks();
            case NEW_SINCE_LAST_CHECK -> r.newSinceLastCheck();
            case NOT_CHECKED_YET -> r.status() == HostStatus.FOUND;
            case FAILED -> r.status() == HostStatus.NOT_CHECKED;
            case IN_SCOPE -> inScope;
            case BURP_FINDINGS -> r.hasLeaks() && burpIssues > 0;
            case NO_TRAFFIC -> r.hasLeaks() && Boolean.FALSE.equals(traffic);
        };
    }

    @Override
    public String toString() {
        return label;
    }
}
