package pro.hirdman.radar.model;

import java.net.IDN;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** Host name rules, the same as the server's: anything else never reaches the table, site map or issues. */
public final class HostNames {

    private static final Pattern SCHEME = Pattern.compile("^[a-z][a-z0-9+.-]*://", Pattern.CASE_INSENSITIVE);
    /** Zones that never resolve on the internet; arpa covers home.arpa and reverse lookups. */
    private static final Set<String> INTERNAL_ZONES = Set.of("local", "localdomain", "internal", "intranet", "lan", "corp",
            "home", "arpa", "localhost", "test", "invalid", "example", "onion");

    private HostNames() {
    }

    /** The name in what was typed or pasted: a URL, user@host, host:port or *.name; empty when there is none. */
    public static Optional<String> domainInput(@Nullable String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String s = SCHEME.matcher(raw.trim()).replaceFirst("");
        if (s.startsWith("//")) {
            s = s.substring(2);
        }
        s = s.split("[/\\\\?#]", 2)[0];
        s = s.substring(s.lastIndexOf('@') + 1);
        s = s.split(":", 2)[0];
        try {
            // DNS knows national names only in their xn-- form.
            return normalize(IDN.toASCII(s.startsWith("*.") ? s.substring(2) : s));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** The domain itself or a name under it; both normalized. */
    public static boolean within(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }

    /** A valid name outside the internal zones: only such names go to the server from traffic and scope checks. */
    public static boolean isPublic(String raw) {
        return normalize(raw).filter(h -> !INTERNAL_ZONES.contains(h.substring(h.lastIndexOf('.') + 1))).isPresent();
    }

    /** Lower-cased name without the trailing dot, or empty for IPs and anything that is not a DNS name. */
    public static Optional<String> normalize(@Nullable String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String h = raw.trim().toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) {
            h = h.substring(0, h.length() - 1);
        }
        if (h.isEmpty() || h.length() > 253) {
            return Optional.empty();
        }
        return isName(h) ? Optional.of(h) : Optional.empty();
    }

    /**
     * Two or more labels of 1 to 63 of a-z, 0-9 and inner hyphens, and a last label that is not all digits (that would be
     * an IPv4 address). A loop instead of a regex: this runs for every row of a project load and every host from traffic.
     */
    private static boolean isName(String h) {
        int labels = 0;
        int start = 0;
        boolean digitsOnly = true;
        for (int i = 0; i <= h.length(); i++) {
            if (i == h.length() || h.charAt(i) == '.') {
                int length = i - start;
                if (length < 1 || length > 63 || h.charAt(start) == '-' || h.charAt(i - 1) == '-') {
                    return false;
                }
                labels++;
                if (i < h.length()) {
                    start = i + 1;
                    digitsOnly = true;
                }
                continue;
            }
            char c = h.charAt(i);
            if ((c >= 'a' && c <= 'z') || c == '-') {
                digitsOnly = false;
            } else if (c < '0' || c > '9') {
                return false;
            }
        }
        return labels >= 2 && !digitsOnly;
    }
}
