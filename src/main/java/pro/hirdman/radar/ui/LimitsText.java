package pro.hirdman.radar.ui;

import java.util.Locale;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.Meta.Limits;

/** The limits line under the results table; none when the server sets no hourly limit. */
public final class LimitsText {

    private LimitsText() {
    }

    public static Optional<String> of(@Nullable Limits l) {
        if (l == null || l.hostsPerHour() <= 0) {
            return Optional.empty();
        }
        if (l.hostsLeft() != null) {
            return Optional.of("Free limits: " + l.maxHosts() + " per check, " + l.hostsPerHour() + " per hour; " + l.hostsLeft()
                    + " left now, +" + perMinute(l.hostsPerHour()) + " a minute");
        }
        return Optional.of("Free limits: up to " + l.maxHosts() + " hosts per check and " + l.hostsPerHour()
                + " per hour from your address.");
    }

    /** What a check of {@code hosts} may cost this hour; none unless the server says how many hosts are left. */
    public static Optional<String> estimate(int hosts, @Nullable Limits l) {
        if (hosts <= 0 || l == null || l.hostsPerHour() <= 0 || l.hostsLeft() == null) {
            return Optional.empty();
        }
        int left = l.hostsLeft();
        String n = hosts == 1 ? "1 host" : hosts + " hosts";
        return Optional.of(hosts <= left ? "Estimate: up to " + n + " of the " + left + " left this hour."
                : "Estimate: up to " + n + ", but only " + left + " are left this hour; the rest stay Not checked yet.");
    }

    /** The hourly limit refills evenly: 5 a minute for 300, one decimal when it does not divide. */
    private static String perMinute(int perHour) {
        return perHour % 60 == 0 ? Integer.toString(perHour / 60) : String.format(Locale.ROOT, "%.1f", perHour / 60.0);
    }
}
