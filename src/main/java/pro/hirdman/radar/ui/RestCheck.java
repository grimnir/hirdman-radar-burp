package pro.hirdman.radar.ui;

import static pro.hirdman.radar.jobs.StatusText.count;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.Meta;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;

/** Subdomains of a scanned domain that no check has reached yet, such as the ones a large scan leaves out. */
record RestCheck(String domain, List<String> hosts) {

    RestCheck {
        hosts = List.copyOf(hosts);
    }

    static final String NONE_LEFT = "Your address has no hosts left to check this hour. Try again later.";

    /** Present once the domain itself was checked and some of its subdomains are still only found. */
    static Optional<RestCheck> of(@Nullable String domain, List<HostResult> rows) {
        return of(domain, rows, h -> false);
    }

    /** As {@link #of(String, List)}, with the hosts most important first: see {@link #ordered}. */
    static Optional<RestCheck> of(@Nullable String domain, List<HostResult> rows, Predicate<String> inScope) {
        if (domain == null || rows.stream().noneMatch(r -> r.host().equals(domain) && r.checked())) {
            return Optional.empty();
        }
        List<String> hosts = ordered(rows, inScope);
        return hosts.isEmpty() ? Optional.empty() : Optional.of(new RestCheck(domain, hosts));
    }

    /**
     * The hosts of the rows that are only found, the server's most important first (3 mail and remote access down to 0, a row
     * without a priority last), then hosts in Burp's scope, then by name.
     */
    static List<String> ordered(List<HostResult> rows, Predicate<String> inScope) {
        Comparator<HostResult> order = Comparator.comparingInt((HostResult r) -> r.priority() == null ? -1 : r.priority())
                .reversed().thenComparing(r -> !inScope.test(r.host())).thenComparing(HostResult::host);
        return rows.stream().filter(r -> r.status() == HostStatus.FOUND).sorted(order).map(HostResult::host).toList();
    }

    /**
     * How many hosts "Check the most important" sends: what the address can check this hour, at most max_hosts, and no more
     * than {@code available}. Without limits the keyless batch of 50 is assumed. Zero when the hour's hosts are used up.
     */
    static int important(Meta.@Nullable Limits limits, int available) {
        if (limits == null) {
            return Math.min(SendConfirm.QUIET_HOSTS, available);
        }
        int left = limits.hostsLeft() == null ? limits.maxHosts() : limits.hostsLeft();
        return Math.max(0, Math.min(Math.min(left, limits.maxHosts()), available));
    }

    static String importantText(int n) {
        return n <= 1 ? "Check the most important" : "Check the " + n + " most important";
    }

    /** The first {@code n} hosts, the most important. */
    List<String> top(int n) {
        return hosts.subList(0, Math.min(Math.max(0, n), hosts.size()));
    }

    String line() {
        return subdomains() + " " + verb() + " not checked yet.";
    }

    /** {@code limits} from a fresh /meta, or null when unknown; the hourly limit tells how long the check takes. */
    String question(Meta.@Nullable Limits limits) {
        String q = "Check " + subdomains() + " that " + verb() + " not checked yet?";
        if (limits == null || limits.hostsPerHour() <= 0 || limits.hostsLeft() == null) {
            return q;
        }
        int left = limits.hostsLeft();
        q += " Your address can check " + count(left, "more host") + " this hour";
        if (hosts.size() <= left) {
            return q + ".";
        }
        int perHour = limits.hostsPerHour();
        int hours = Math.ceilDiv(hosts.size() - left, perHour);
        return q + " and " + perHour + " an hour after that, so this takes about " + hours + " h; keep Burp open.";
    }

    private String subdomains() {
        return count(hosts.size(), "subdomain") + " of " + domain;
    }

    private String verb() {
        return hosts.size() == 1 ? "is" : "are";
    }
}
