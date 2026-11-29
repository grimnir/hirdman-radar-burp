package pro.hirdman.radar.export;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.Json;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.model.AttackOrder;
import pro.hirdman.radar.model.DomainCard;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.Risk;

/** Rows of the plugin tab as a JSON or CSV file: counts and finding names, as the table shows them. */
public final class ResultsExport {

    public static final String NOTE = "Counts only: no accounts, passwords, raw records or dumps.";
    /** The JSON layout: 2 writes codes for status, risk and login page; a file without it is from 0.2, which wrote labels. */
    static final int SCHEMA = 2;
    static final String HEADER = "host,domain,status,risk,scope,stealer,work_accounts,personal_accounts,db_records,latest_breach,"
            + "checked_at,breach_sources,findings,login_page,change,"
            + "type,triage,start_here,login_kind";
    private static final Gson PRETTY = new GsonBuilder().setPrettyPrinting().serializeNulls().disableHtmlEscaping().create();

    private static final Gson LINES = new GsonBuilder().serializeNulls().disableHtmlEscaping().create();

    private ResultsExport() {
    }

    public static String json(@Nullable String domain, List<HostResult> rows, Predicate<String> inScope,
            @Nullable String site, String version, Instant now) {
        return json(domain, rows, inScope, site, version, now, null);
    }

    /**
     * Counts a check did not produce are null, never 0. {@code card} is the domain's card from its last scan: written as
     * "domain_card" with the parts the server sent, and left out when there is none.
     */
    public static String json(@Nullable String domain, List<HostResult> rows, Predicate<String> inScope,
            @Nullable String site, String version, Instant now, @Nullable DomainCard card) {
        JsonObject root = new JsonObject();
        root.addProperty("tool", "Hirdman Radar");
        root.addProperty("schema", SCHEMA);
        root.addProperty("version", version);
        root.addProperty("exported_at", now.toString());
        root.addProperty("domain", domain);
        root.addProperty("report_url", IssuePlanner.siteUrl(domain, site).orElse(null));
        root.addProperty("note", NOTE);
        if (card != null && !card.isEmpty()) {
            JsonObject c = new JsonObject();
            c.addProperty("emails", card.emails());
            c.addProperty("urls", card.urls());
            c.addProperty("risk", card.risk());
            c.addProperty("subdomains_found", card.found());
            c.addProperty("subdomains_checked", card.checked());
            // Parts the server did not send are left out, not written as null.
            c.entrySet().removeIf(e -> e.getValue().isJsonNull());
            root.add("domain_card", c);
        }
        JsonArray hosts = new JsonArray();
        for (HostResult r : rows) {
            boolean counted = r.checked();
            JsonObject h = new JsonObject();
            h.addProperty("host", r.host());
            h.addProperty("domain", r.domain());
            h.addProperty("status", r.status().code());
            if (r.priority() != null) {
                // The server's word on the subdomain: 3 mail and remote access, 2 business systems, 1 API and dev, 0 the rest.
                h.addProperty("priority", r.priority());
            }
            h.addProperty("risk", r.risk() == Risk.NONE ? null : r.risk().code());
            h.addProperty("in_scope", inScope.test(r.host()));
            h.addProperty("stealer", counted ? Integer.valueOf(r.stealer()) : null);
            h.addProperty("work_accounts", counted ? Integer.valueOf(r.work()) : null);
            h.addProperty("personal_accounts", counted ? Integer.valueOf(r.personal()) : null);
            h.addProperty("db_records", counted ? Long.valueOf(r.dbRecords()) : null);
            if (counted && r.wholeDomain()) {
                // Only the root of a domain scan: its DB records count the domain and all its subdomains.
                h.addProperty("db_whole_domain", true);
            }
            h.addProperty("latest_breach", r.latestBreach());
            if (r.login() == null) {
                h.add("login_page", JsonNull.INSTANCE);
            } else {
                JsonObject login = new JsonObject();
                login.addProperty("type", r.login().code());
                login.addProperty("path", r.login().path());
                h.add("login_page", login);
            }
            if (counted) {
                JsonArray sources = new JsonArray();
                for (BreachSource s : r.sources()) {
                    JsonObject o = new JsonObject();
                    o.addProperty("name", s.name());
                    o.addProperty("date", s.date());
                    o.addProperty("count", s.count());
                    sources.add(o);
                }
                h.add("breach_sources", sources);
            } else {
                h.add("breach_sources", JsonNull.INSTANCE);
            }
            h.addProperty("checked_at", r.checkedAt() == null ? null : r.checkedAt().toString());
            JsonArray findings = new JsonArray();
            for (Finding f : r.findings()) {
                JsonObject o = new JsonObject();
                o.addProperty("name", Json.oneLine(f.name()));
                o.addProperty("severity", Json.oneLine(f.severity()));
                o.addProperty("confidence", Json.oneLine(f.confidence()));
                // Lets an import of this file make the same Burp issues.
                o.addProperty("kind", Json.oneLine(f.kind()));
                findings.add(o);
            }
            h.add("findings", findings);
            h.add("previous", previous(r.previous()));
            // The reviewer's own status and note; they stay in the project and this file, never go to the server.
            h.addProperty("triage", r.triage().status().code());
            h.addProperty("note", r.triage().note().isEmpty() ? null : r.triage().note());
            hosts.add(h);
        }
        root.add("hosts", hosts);
        return PRETTY.toJson(root) + "\n";
    }

    /** The counts of the check before, named as the host's own; null when not known. */
    private static JsonElement previous(HostResult.@Nullable Previous p) {
        if (p == null) {
            return JsonNull.INSTANCE;
        }
        JsonObject o = new JsonObject();
        o.addProperty("stealer", p.stealer());
        o.addProperty("work_accounts", p.work());
        o.addProperty("personal_accounts", p.personal());
        o.addProperty("db_records", p.dbRecords());
        if (p.wholeDomain()) {
            o.addProperty("db_whole_domain", true);
        }
        o.addProperty("checked_at", p.checkedAt() == null ? null : p.checkedAt().toString());
        return o;
    }

    /**
     * One flat JSON object per line, a host each, for a log store: the table's columns and nothing more. A count a check did not
     * produce is null. The reviewer's triage never goes in.
     */
    public static String jsonLines(List<HostResult> rows, Predicate<String> inScope, String version, Instant now) {
        StringBuilder b = new StringBuilder();
        for (HostResult r : rows) {
            boolean counted = r.checked();
            JsonObject o = new JsonObject();
            o.addProperty("host.name", r.host());
            o.addProperty("domain", r.domain());
            o.addProperty("event.created", now.toString());
            o.addProperty("radar.risk", r.risk() == Risk.NONE ? null : r.risk().code());
            o.addProperty("radar.stealer", counted ? Integer.valueOf(r.stealer()) : null);
            o.addProperty("radar.work", counted ? Integer.valueOf(r.work()) : null);
            o.addProperty("radar.host_logins", counted ? Integer.valueOf(r.personal()) : null);
            o.addProperty("radar.db_records", counted ? Long.valueOf(r.dbRecords()) : null);
            o.addProperty("radar.latest_breach", r.latestBreach());
            o.addProperty("radar.checked_at", r.checkedAt() == null ? null : r.checkedAt().toString());
            o.addProperty("radar.in_scope", inScope.test(r.host()));
            o.addProperty("tool.version", version);
            o.addProperty("radar.notice", ReportBlock.COUNTS_ONLY);
            b.append(LINES.toJson(o)).append('\n');
        }
        return b.toString();
    }

    /**
     * The columns of 0.2.0 first, then type (the server's priority 0 to 3), triage (the status code), start_here (P1 to P4,
     * worked out as in the table, a breach is recent within {@link AttackOrder#RECENT_MONTHS} months of {@code now}, by UTC
     * day) and login_kind (the login page's code); an absent value is an empty cell.
     */
    public static String csv(List<HostResult> rows, Predicate<String> inScope, Instant now) {
        long cutoff = AttackOrder.cutoffDay(now.atZone(ZoneOffset.UTC).toLocalDate(), AttackOrder.RECENT_MONTHS);
        StringBuilder b = new StringBuilder(HEADER).append('\n');
        for (HostResult r : rows) {
            boolean counted = r.checked();
            String findings = r.findings().stream()
                    .map(f -> Objects.toString(Json.oneLine(f.name()), "") + " (" + Objects.toString(Json.oneLine(f.severity()), "") + ")")
                    .collect(Collectors.joining("; "));
            b.append(Stream.of(r.host(), r.domain(), r.status().label(), r.risk().label(), inScope.test(r.host()) ? "in" : "out",
                    counted ? String.valueOf(r.stealer()) : "", counted ? String.valueOf(r.work()) : "",
                    counted ? String.valueOf(r.personal()) : "", counted ? String.valueOf(r.dbRecords()) : "",
                    Objects.toString(r.latestBreach(), ""), r.checkedAt() == null ? "" : r.checkedAt().toString(),
                    sources(r), findings, r.login() == null ? "" : r.login().label() + " at " + r.login().path(), r.changeText(),
                    r.priority() == null ? "" : String.valueOf(r.priority()), r.triage().status().code(),
                    AttackOrder.band(AttackOrder.points(r, AttackOrder.recent(AttackOrder.breachDay(r.latestBreach()), cutoff))),
                    r.login() == null ? "" : r.login().code())
                    .map(ResultsExport::cell).collect(Collectors.joining(","))).append('\n');
        }
        return b.toString();
    }

    private static final Pattern NEEDS_QUOTES = Pattern.compile("[,\"\r\n]");

    /** RFC 4180 quoting; a leading = + - @ gets a quote mark so spreadsheets do not run it as a formula. */
    public static String cell(@Nullable String v) {
        if (v == null || v.isEmpty()) {
            return "";
        }
        String s = "=+-@\t\r".indexOf(v.charAt(0)) >= 0 ? "'" + v : v;
        return NEEDS_QUOTES.matcher(s).find() ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
    }

    public static String fileName(@Nullable String domain, String ext) {
        return "hirdman-radar-" + (domain == null ? "results" : domain) + "." + ext;
    }

    /** "name: count (date); ..." */
    private static String sources(HostResult r) {
        return r.sources().stream().map(s -> s.name() + ": " + s.count() + (s.date() == null ? "" : " (" + s.date() + ")"))
                .collect(Collectors.joining("; "));
    }

}
