package pro.hirdman.radar.model;

import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.temporal.TemporalAdjusters;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Where to start: a score per host from what its row already holds, and the band P1 (first) to P4 behind it. Nothing is
 * stored or sent.
 */
public final class AttackOrder {

    /** A breach date that is missing or not YYYY, YYYY-MM or YYYY-MM-DD. */
    public static final long UNKNOWN = Long.MIN_VALUE;
    /** A breach this recent adds a point. */
    public static final int RECENT_MONTHS = 12;
    static final int P1 = 7;
    static final int P2 = 4;
    /** Labels of VPN, single sign-on and remote access pages; any other known product is worth less. */
    private static final Set<String> REMOTE = Set.of("AD FS sign-in", "Outlook on the web", "Exchange admin center",
            "FortiGate SSL VPN", "Cisco AnyConnect VPN", "Ivanti Connect Secure VPN", "Palo Alto GlobalProtect VPN",
            "Citrix Gateway", "F5 BIG-IP APM", "Keycloak sign-in", "Remote Desktop Web Access", "CAS sign-in",
            "SonicWall SSL VPN", "Sophos", "Check Point", "VMware Horizon");
    private static final List<String> BANDS = List.of("P1", "P2", "P3", "P4");

    private AttackOrder() {
    }

    /**
     * Login page 3 (VPN, sign-on, remote access or federated sign-in), 2 (other known product or HTTP auth) or 1 (password form); Infostealer 3; Work 2; Host
     * logins 1; a recent breach 1; the server's top priority 2.
     */
    public static int points(HostResult r, boolean recentBreach) {
        int p = 0;
        LoginPage login = r.login();
        if (login != null) {
            p += switch (login.kind()) {
                case FEDERATED -> 3;
                case KNOWN_PATH -> REMOTE.contains(login.label()) ? 3 : 2;
                case HTTP_AUTH -> 2;
                case PASSWORD_FORM -> 1;
            };
        }
        p += r.stealer() > 0 ? 3 : 0;
        p += r.work() > 0 ? 2 : 0;
        p += r.personal() > 0 ? 1 : 0;
        p += recentBreach ? 1 : 0;
        return topPriority(r) ? p + 2 : p;
    }

    /** 0 for P1 (7 points and more), 1 for P2 (from 4), 2 for P3 (from 1), 3 for P4: the smaller, the earlier. */
    public static int rank(int points) {
        return points >= P1 ? 0 : points >= P2 ? 1 : points > 0 ? 2 : 3;
    }

    public static String band(int points) {
        return BANDS.get(rank(points));
    }

    /** The reasons behind the score, in the order of the weights; empty when there are none. */
    public static String reasons(HostResult r, boolean recentBreach) {
        List<String> out = new ArrayList<>();
        LoginPage login = r.login();
        if (login != null) {
            out.add(switch (login.kind()) {
                case KNOWN_PATH, FEDERATED -> "login page seen: " + login.label();
                case HTTP_AUTH -> "HTTP auth seen: " + login.label();
                case PASSWORD_FORM -> "password form seen";
            });
        }
        if (r.stealer() > 0) {
            out.add(r.stealer() + (r.stealer() == 1 ? " infostealer record" : " infostealer records"));
        }
        if (r.work() > 0) {
            out.add(r.work() + (r.work() == 1 ? " work email record" : " work email records"));
        }
        if (r.personal() > 0) {
            out.add(r.personal() + (r.personal() == 1 ? " host login record" : " host login records"));
        }
        if (recentBreach) {
            out.add("breach in the last " + RECENT_MONTHS + " months");
        }
        if (topPriority(r)) {
            out.add("remote access host");
        }
        return String.join(", ", out);
    }

    /** The server's top priority: a remote access host. */
    public static boolean topPriority(HostResult r) {
        Integer priority = r.priority();
        return priority != null && priority == HostResult.MAX_PRIORITY;
    }

    /** The last day a breach date may mean (a year means its December 31), as an epoch day, or {@link #UNKNOWN}. */
    public static long breachDay(@Nullable String date) {
        if (date == null) {
            return UNKNOWN;
        }
        int n = date.length();
        if ((n != 4 && n != 7 && n != 10) || !digits(date, 0, 4) || (n > 4 && (date.charAt(4) != '-' || !digits(date, 5, 7)))
                || (n > 7 && (date.charAt(7) != '-' || !digits(date, 8, 10)))) {
            return UNKNOWN;
        }
        try {
            int year = Integer.parseInt(date, 0, 4, 10);
            if (n == 4) {
                return LocalDate.of(year, 12, 31).toEpochDay();
            }
            LocalDate first = LocalDate.of(year, Integer.parseInt(date, 5, 7, 10), 1);
            return n == 7 ? first.with(TemporalAdjusters.lastDayOfMonth()).toEpochDay()
                    : first.withDayOfMonth(Integer.parseInt(date, 8, 10, 10)).toEpochDay();
        } catch (DateTimeException e) {
            return UNKNOWN;
        }
    }

    private static boolean digits(String s, int from, int to) {
        for (int i = from; i < to; i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    /** The epoch day {@code months} before {@code today}: a breach on that day or later is recent. */
    public static long cutoffDay(LocalDate today, int months) {
        return today.minusMonths(months).toEpochDay();
    }

    public static boolean recent(long breachDay, long cutoffDay) {
        return breachDay != UNKNOWN && breachDay >= cutoffDay;
    }
}
