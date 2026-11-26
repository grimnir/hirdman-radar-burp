package pro.hirdman.radar.model;

import java.util.Locale;
import java.util.StringJoiner;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.DbStats;
import pro.hirdman.radar.api.ServerEvent.Done;
import pro.hirdman.radar.api.ServerEvent.SubdomainLimit;

/**
 * What the last domain scan said about the domain as a whole: emails and URLs in breached databases and the risk word, and how
 * many subdomains were found and checked. Every part is optional: a server that sends less gives a shorter card.
 */
public record DomainCard(@Nullable Long emails, @Nullable Long urls, @Nullable String risk, @Nullable Integer found,
        @Nullable Integer checked) {

    public DomainCard {
        emails = emails == null ? null : Math.max(0, emails);
        urls = urls == null ? null : Math.max(0, urls);
        if (risk != null) {
            String word = risk.strip();
            risk = word.isEmpty() ? null : word.substring(0, Math.min(word.length(), DbStats.MAX_RISK));
        }
        found = found == null ? null : Math.max(0, found);
        checked = checked == null ? null : Math.max(0, checked);
        if (found != null && checked != null && found < checked) {
            found = checked;
        }
    }

    /**
     * The card of a scan from its events: {@code db} is db_stats, {@code done} the done event and {@code limit} the
     * subdomain_limit event, each null when the server did not send it.
     */
    public static DomainCard of(@Nullable DbStats db, @Nullable Done done, @Nullable SubdomainLimit limit) {
        Integer total = null;
        if (done != null && done.totalSubdomains() > 0) {
            total = done.totalSubdomains();
        } else if (limit != null) {
            total = limit.count();
        }
        // The server counts hosts whose account check could not run in the total; they are not checked.
        Integer checked = total == null ? null : Math.max(0, total - (done == null ? 0 : Math.max(0, done.uncheckedHosts())));
        Integer found = limit != null ? Integer.valueOf(limit.discovered()) : total;
        return new DomainCard(db == null ? null : db.emailCount(), db == null ? null : db.urlCount(),
                db == null ? null : db.risk(), found, checked);
    }

    private static String count(long n, String noun) {
        return n + " " + noun + (n == 1 ? "" : "s");
    }

    public boolean isEmpty() {
        return emails == null && urls == null && risk == null && found == null && checked == null;
    }

    /**
     * "example.com: 120 emails and 45 URLs in breached databases, risk High. 612 subdomains found, 400 checked."; parts the
     * server did not send are left out, and an empty card gives "".
     */
    public String line(String domain) {
        StringJoiner parts = new StringJoiner(" ");
        String counts = null;
        if (emails != null && urls != null) {
            counts = count(emails, "email") + " and " + count(urls, "URL");
        } else if (emails != null) {
            counts = count(emails, "email");
        } else if (urls != null) {
            counts = count(urls, "URL");
        }
        String level = risk == null ? null : "risk " + risk.substring(0, 1).toUpperCase(Locale.ROOT) + risk.substring(1);
        if (counts != null) {
            parts.add(counts + " in breached databases" + (level == null ? "" : ", " + level) + ".");
        } else if (level != null) {
            parts.add("Breached databases: " + level + ".");
        }
        if (found != null && checked != null) {
            parts.add(count(found, "subdomain") + " found, " + checked + " checked.");
        } else if (found != null) {
            parts.add(count(found, "subdomain") + " found.");
        } else if (checked != null) {
            parts.add(count(checked, "subdomain") + " checked.");
        }
        return parts.length() == 0 ? "" : domain + ": " + parts;
    }
}
