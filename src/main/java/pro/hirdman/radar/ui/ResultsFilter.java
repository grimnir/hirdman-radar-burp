package pro.hirdman.radar.ui;

import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.AttackOrder;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.Triage;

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
    NO_TRAFFIC("Leaks, no traffic yet"),
    BREACH_6("Breach in last 6 months", 6),
    BREACH_12("Breach in last 12 months", 12),
    BREACH_24("Breach in last 24 months", 24),
    STALE("Checked more than 7 days ago"),
    NOT_TRIAGED("Not triaged");

    private final String label;
    private final int months;

    ResultsFilter(String label) {
        this(label, 0);
    }

    ResultsFilter(String label, int months) {
        this.label = label;
        this.months = months;
    }

    /** How far back a breach may be for this filter, in months; 0 for the filters that do not look at breaches. */
    int months() {
        return months;
    }

    /**
     * {@code burpIssues} is -1 and {@code traffic} null while not known; the filters that need them keep known hosts only.
     * {@code breachDay} is the epoch day of the latest breach or {@link AttackOrder#UNKNOWN}, {@code cutoff} the oldest day
     * that is recent for {@link #months()}, and {@code stale} says the last check is older than 7 days.
     */
    boolean keeps(HostResult r, boolean inScope, int burpIssues, @Nullable Boolean traffic, long breachDay, long cutoff,
            boolean stale) {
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
            case BREACH_6, BREACH_12, BREACH_24 -> AttackOrder.recent(breachDay, cutoff);
            case STALE -> stale;
            case NOT_TRIAGED -> r.triage().status() == Triage.Status.NEW;
        };
    }

    @Override
    public String toString() {
        return label;
    }
}
