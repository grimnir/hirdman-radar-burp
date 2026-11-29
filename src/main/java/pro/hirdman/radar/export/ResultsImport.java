package pro.hirdman.radar.export;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import java.io.IOException;
import java.io.StringReader;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.Json;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.HostNames;
import pro.hirdman.radar.model.DomainCard;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostResult.Previous;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.Risk;
import pro.hirdman.radar.model.Triage;

/**
 * Reads a JSON file of {@link ResultsExport} back into rows. The file can come from anyone, so it is all or nothing: any
 * field the export does not write, or writes otherwise, refuses the whole file. Two kinds of file are read: one without
 * {@code schema} is a 0.2 export, whose status, risk and login page are labels, and one of a schema above the current
 * is read tolerantly. A tolerant read skips unknown fields, rows with an unknown status or risk, and unknown login pages
 * (the row stays), and lists them. Values of the fields this version knows are checked the same in every case. Server
 * texts are not in the export, so imported findings have none.
 */
public final class ResultsImport {

    /** Far above any export: one host takes well under a kilobyte. */
    public static final int MAX_CHARS = 32 * 1024 * 1024;
    /** As many rows as a project loads. */
    static final int MAX_HOSTS = 100_000;
    /** The export writes one-line texts of at most 300 characters. */
    static final int MAX_TEXT = 1_000;
    /** How many skipped fields and rows are named in the summary; the rest are only counted. */
    static final int MAX_NOTES = 10;
    /** A check time this far past now is a wrong clock, not a check. */
    private static final Duration CLOCK_SLACK = Duration.ofMinutes(5);
    private static final int MAX_FIELD_SHOWN = 40;

    private static final Set<String> TOP = Set.of("tool", "schema", "version", "exported_at", "domain", "report_url", "note", "domain_card", "hosts");
    private static final Set<String> HOST = Set.of("host", "domain", "status", "risk", "in_scope", "stealer", "work_accounts",
            "personal_accounts", "db_records", "db_whole_domain", "priority", "latest_breach", "login_page", "breach_sources", "checked_at", "findings",
            "previous", "triage", "note");
    private static final Set<String> COUNTS = Set.of("stealer", "work_accounts", "personal_accounts", "db_records");
    private static final Set<String> FINDING = Set.of("name", "severity", "confidence", "kind");
    private static final Set<String> SOURCE = Set.of("name", "date", "count");
    private static final Set<String> LOGIN = Set.of("type", "path");
    private static final Set<String> PREVIOUS = Set.of("stealer", "work_accounts", "personal_accounts", "db_records", "db_whole_domain",
            "checked_at");

    /** Why a file was not imported, in words for the user. */
    public static final class Refused extends Exception {
        Refused(String message) {
            super(message);
        }
    }

    /**
     * The rows of a file in file order, and what a newer file had that this version skipped: {@code skipped} counts it
     * all, {@code notes} names the first {@link #MAX_NOTES}.
     */
    public record Imported(List<HostResult> rows, List<String> notes, int skipped, @Nullable String domain,
            @Nullable DomainCard card) {

        public Imported(List<HostResult> rows, List<String> notes, int skipped) {
            this(rows, notes, skipped, null, null);
        }
    }

    private final Instant now;
    /** A file of a newer schema: unknown fields and rows are skipped, not refused. */
    private final boolean tolerant;
    /** A file of 0.2: labels in place of codes. */
    private final boolean legacy;
    private final List<String> notes = new ArrayList<>();
    private int skipped;

    private ResultsImport(Instant now, boolean tolerant, boolean legacy) {
        this.now = now;
        this.tolerant = tolerant;
        this.legacy = legacy;
    }

    /** The rows of an export, in file order; {@code now} bounds check times. */
    public static Imported parse(@Nullable String json, Instant now) throws Refused {
        return parse(json, now, MAX_HOSTS);
    }

    static Imported parse(@Nullable String json, Instant now, int maxHosts) throws Refused {
        if (json != null && json.length() > MAX_CHARS) {
            throw new Refused("the file is too large");
        }
        if (json == null || json.isBlank()) {
            throw new Refused("the file is empty");
        }
        JsonElement parsed = parseStrict(json);
        if (parsed == null) {
            throw new Refused("the file is not JSON");
        }
        if (!(parsed instanceof JsonObject root) || !(root.get("tool") instanceof JsonPrimitive tool)
                || !"Hirdman Radar".equals(tool.getAsString())) {
            throw new Refused("the file is not a Hirdman Radar JSON export");
        }
        int schema = schema(root);
        ResultsImport in = new ResultsImport(now, schema > ResultsExport.SCHEMA, schema == 0);
        return in.read(root, maxHosts);
    }

    /** 0 for a file without a schema (0.2), else the schema, which is at least 2. */
    private static int schema(JsonObject root) throws Refused {
        if (!root.has("schema")) {
            return 0;
        }
        try {
            long v = count(root, "schema", "", Integer.MAX_VALUE);
            if (v >= ResultsExport.SCHEMA) {
                return (int) v;
            }
        } catch (Refused e) {
            // Said below, with the rule for a schema.
        }
        throw new Refused("schema is not a whole number of 2 or more");
    }

    private Imported read(JsonObject root, int maxHosts) throws Refused {
        known(root, TOP, "");
        if (!(root.get("hosts") instanceof JsonArray hosts)) {
            throw new Refused("the file has no host list");
        }
        for (String name : List.of("version", "exported_at", "domain", "report_url", "note")) {
            text(root, name, "");
        }
        if (hosts.size() > maxHosts) {
            throw new Refused("the file has more than " + maxHosts + " hosts");
        }
        List<HostResult> rows = new ArrayList<>(hosts.size());
        Map<String, Integer> seen = new HashMap<>();
        for (int i = 0; i < hosts.size(); i++) {
            HostResult row = host(hosts.get(i), i + 1, seen);
            if (row != null) {
                rows.add(row);
            }
        }
        String domain = root.get("domain") instanceof JsonPrimitive d && d.isString()
                ? HostNames.normalize(d.getAsString()).orElse(null) : null;
        return new Imported(rows, List.copyOf(notes), skipped, domain, card(root));
    }

    /** The domain card of the file; a part that is not a plain count or text is left out. */
    private static @Nullable DomainCard card(JsonObject root) {
        if (!(root.get("domain_card") instanceof JsonObject c)) {
            return null;
        }
        String risk = c.get("risk") instanceof JsonPrimitive r && r.isString() ? Json.oneLine(r.getAsString()) : null;
        Long found = number(c.get("subdomains_found"));
        Long checked = number(c.get("subdomains_checked"));
        DomainCard card = new DomainCard(number(c.get("emails")), number(c.get("urls")), risk,
                found == null ? null : (int) Math.min(found, Integer.MAX_VALUE),
                checked == null ? null : (int) Math.min(checked, Integer.MAX_VALUE));
        return card.isEmpty() ? null : card;
    }

    private static @Nullable Long number(@Nullable JsonElement e) {
        return e instanceof JsonPrimitive p && p.isNumber() && p.getAsString().matches("\\d{1,15}") ? Long.valueOf(p.getAsString())
                : null;
    }

    /** Strict JSON, one value and nothing after it; null when the text is not that. */
    private static @Nullable JsonElement parseStrict(String json) {
        try {
            JsonReader reader = new JsonReader(new StringReader(json));
            reader.setStrictness(Strictness.STRICT);
            JsonElement root = JsonParser.parseReader(reader);
            return reader.peek() == JsonToken.END_DOCUMENT ? root : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /** The row, or null when a tolerant read skips it. */
    private @Nullable HostResult host(JsonElement el, int n, Map<String, Integer> seen) throws Refused {
        if (!(el instanceof JsonObject o)) {
            throw new Refused("host " + n + " is not an object");
        }
        String rawHost = text(o, "host", "host " + n + ": ");
        Optional<String> host = HostNames.normalize(rawHost);
        if (host.isEmpty()) {
            throw new Refused("host " + n + ": host " + quote(rawHost) + " is not a host name");
        }
        Integer first = seen.putIfAbsent(host.get(), n);
        if (first != null) {
            throw new Refused("host " + n + " repeats host " + first);
        }
        String at = "host " + n + " (" + host.get() + "): ";
        String rawDomain = text(o, "domain", at);
        Optional<String> domain = HostNames.normalize(rawDomain);
        if (domain.isEmpty()) {
            throw new Refused(at + "domain " + quote(rawDomain) + " is not a host name");
        }
        if (!HostNames.within(host.get(), domain.get())) {
            throw new Refused(at + "host is not under its domain " + domain.get());
        }
        String statusText = text(o, "status", at);
        HostStatus status = status(statusText);
        if (status == null) {
            return skipRow(at + "unknown status " + quote(statusText));
        }
        if (!riskKnown(text(o, "risk", at))) {
            return skipRow(at + "risk is not a risk");
        }
        known(o, HOST, at);
        // The reviewer's triage is read for its shape only: a project keeps its own, and an import never replaces it.
        String triage = text(o, "triage", at);
        if (triage != null && java.util.Arrays.stream(Triage.Status.values()).noneMatch(t -> t.code().equals(triage))) {
            throw new Refused(at + "triage is not a status");
        }
        text(o, "note", at);
        if (present(o, "in_scope") && !(o.get("in_scope") instanceof JsonPrimitive p && p.isBoolean())) {
            throw new Refused(at + "in_scope is not true or false");
        }
        text(o, "latest_breach", at);
        Instant checkedAt = time(o, "checked_at", at);
        LoginPage login = login(o, at);
        List<Finding> findings = findings(o, at);
        List<BreachSource> sources = sources(o, at);
        Previous previous = previous(o, at);

        if (status == HostStatus.FOUND || status == HostStatus.NOT_CHECKED) {
            String what = status == HostStatus.FOUND ? "a host not checked yet" : "a failed check";
            if (COUNTS.stream().anyMatch(c -> present(o, c))) {
                throw new Refused(at + what + " has no counts");
            }
            if (!findings.isEmpty()) {
                throw new Refused(at + what + " has no findings");
            }
            if (!sources.isEmpty()) {
                throw new Refused(at + what + " has no breach sources");
            }
            if (status == HostStatus.FOUND && (checkedAt != null || previous != null)) {
                throw new Refused(at + what + " has no check time and no previous check");
            }
            return new HostResult(host.get(), domain.get(), status, 0, 0, 0, 0, List.of(), checkedAt, List.of(), login, false,
                    previous, false, priority(o, at));
        }
        if (status == HostStatus.CHECKED && findings.isEmpty()) {
            throw new Refused(at + "status says leaks found but the host has no findings");
        }
        if (status == HostStatus.CLEAN && !findings.isEmpty()) {
            throw new Refused(at + "status says nothing found but the host has findings");
        }
        return new HostResult(host.get(), domain.get(), status, intCount(o, "stealer", at), intCount(o, "work_accounts", at),
                intCount(o, "personal_accounts", at), count(o, "db_records", at, Long.MAX_VALUE), findings, checkedAt, sources, login,
                false, previous, flag(o, "db_whole_domain", at), priority(o, at));
    }

    /** A tolerant read skips the row and says why; any other read refuses the file. */
    private @Nullable HostResult skipRow(String why) throws Refused {
        if (!tolerant) {
            throw new Refused(why);
        }
        note(why);
        return null;
    }

    private void note(String what) {
        skipped++;
        if (notes.size() < MAX_NOTES) {
            notes.add(what);
        }
    }

    /** The status of a code, or of a label in a file of 0.2; null when it is neither. */
    private @Nullable HostStatus status(@Nullable String value) {
        for (HostStatus s : HostStatus.values()) {
            if ((legacy ? s.label() : s.code()).equals(value)) {
                return s;
            }
        }
        return null;
    }

    /** No risk, or a code (a label in a file of 0.2) of a risk a host can have. */
    private boolean riskKnown(@Nullable String value) {
        if (value == null) {
            return true;
        }
        for (Risk r : Risk.values()) {
            if (r != Risk.NONE && (legacy ? r.label() : r.code()).equals(value)) {
                return true;
            }
        }
        return false;
    }

    private List<Finding> findings(JsonObject o, String at) throws Refused {
        if (!present(o, "findings")) {
            return List.of();
        }
        if (!(o.get("findings") instanceof JsonArray a)) {
            throw new Refused(at + "findings is not a list");
        }
        List<Finding> out = new ArrayList<>();
        for (int i = 0; i < a.size(); i++) {
            String finding = at + "finding " + (i + 1);
            if (!(a.get(i) instanceof JsonObject f)) {
                throw new Refused(finding + " is not an object");
            }
            String fat = finding + ": ";
            known(f, FINDING, fat);
            out.add(new Finding(line(f, "kind", fat), line(f, "severity", fat), line(f, "confidence", fat), line(f, "name", fat),
                    null, null, null));
        }
        return out;
    }

    private List<BreachSource> sources(JsonObject o, String at) throws Refused {
        if (!present(o, "breach_sources")) {
            return List.of();
        }
        String sat = at + "breach_sources: ";
        if (!(o.get("breach_sources") instanceof JsonArray a)) {
            throw new Refused(at + "breach_sources is not a list");
        }
        List<BreachSource> out = new ArrayList<>();
        for (JsonElement el : a) {
            if (!(el instanceof JsonObject s)) {
                throw new Refused(sat + "an entry is not an object");
            }
            known(s, SOURCE, sat);
            out.add(new BreachSource(line(s, "name", sat), text(s, "date", sat), intCount(s, "count", sat)));
        }
        return out;
    }

    private @Nullable LoginPage login(JsonObject o, String at) throws Refused {
        if (!present(o, "login_page")) {
            return null;
        }
        String lat = at + "login_page: ";
        if (!(o.get("login_page") instanceof JsonObject l)) {
            throw new Refused(at + "login_page is not an object");
        }
        known(l, LOGIN, lat);
        String type = text(l, "type", lat);
        Optional<LoginPage> page = LoginPage.exported(type, text(l, "path", lat), legacy);
        if (page.isPresent()) {
            return page.get();
        }
        // A type this version does not know is a newer file's; a known type with a bad path is still refused.
        if (!tolerant || LoginPage.knownType(type, legacy)) {
            throw new Refused(at + "login_page is not one the plugin writes");
        }
        note(at + "login_page is not one this version knows, left out");
        return null;
    }

    private @Nullable Previous previous(JsonObject o, String at) throws Refused {
        if (!present(o, "previous")) {
            return null;
        }
        String pat = at + "previous: ";
        if (!(o.get("previous") instanceof JsonObject p)) {
            throw new Refused(at + "previous is not an object");
        }
        known(p, PREVIOUS, pat);
        return new Previous(intCount(p, "stealer", pat), intCount(p, "work_accounts", pat), intCount(p, "personal_accounts", pat),
                count(p, "db_records", pat, Long.MAX_VALUE), time(p, "checked_at", pat), flag(p, "db_whole_domain", pat));
    }

    /** Refuses the first field not in {@code allowed}; a tolerant read skips it and says so. */
    private void known(JsonObject o, Set<String> allowed, String at) throws Refused {
        for (String key : o.keySet()) {
            if (!allowed.contains(key)) {
                if (!tolerant) {
                    throw new Refused(at + "unknown field " + quote(key));
                }
                note(at + "unknown field " + quote(key));
            }
        }
    }

    /** The server's priority of a subdomain, 0 to 3, or null when the file has none. */
    private @Nullable Integer priority(JsonObject o, String at) throws Refused {
        if (!present(o, "priority")) {
            return null;
        }
        try {
            return (int) count(o, "priority", at, HostResult.MAX_PRIORITY);
        } catch (Refused e) {
            // A newer file may score hosts differently: that field is skipped, the row is kept.
            if (!tolerant) {
                throw e;
            }
            note(e.getMessage() + ", left out");
            return null;
        }
    }

    /** An optional true or false; absent counts as false. */
    private static boolean flag(JsonObject o, String name, String at) throws Refused {
        if (!present(o, name)) {
            return false;
        }
        if (o.get(name) instanceof JsonPrimitive p && p.isBoolean()) {
            return p.getAsBoolean();
        }
        throw new Refused(at + name + " is not true or false");
    }

    private static boolean present(JsonObject o, String name) {
        return o.has(name) && !o.get(name).isJsonNull();
    }

    /** A string field, or null when absent or null. */
    private static @Nullable String text(JsonObject o, String name, String at) throws Refused {
        if (!present(o, name)) {
            return null;
        }
        if (!(o.get(name) instanceof JsonPrimitive p) || !p.isString()) {
            throw new Refused(at + name + " is not text");
        }
        if (p.getAsString().length() > MAX_TEXT) {
            throw new Refused(at + name + " is too long");
        }
        return p.getAsString();
    }

    /** A text shown in the tab: one plain line, as the export writes it. */
    private static @Nullable String line(JsonObject o, String name, String at) throws Refused {
        return Json.oneLine(text(o, name, at));
    }

    /** A required count: plain digits only, so signs, fractions, exponents and quoted numbers are refused. */
    private static long count(JsonObject o, String name, String at, long max) throws Refused {
        if (!present(o, name)) {
            throw new Refused(at + name + " is missing");
        }
        if (o.get(name) instanceof JsonPrimitive p && p.isNumber() && p.getAsString().matches("\\d{1,19}")) {
            try {
                long v = Long.parseLong(p.getAsString());
                if (v <= max) {
                    return v;
                }
            } catch (NumberFormatException e) {
                // Past a long: refused below.
            }
        }
        throw new Refused(at + name + " is not a whole number of 0 or more");
    }

    /** A required count that fits an int. */
    private static int intCount(JsonObject o, String name, String at) throws Refused {
        return (int) count(o, name, at, Integer.MAX_VALUE);
    }

    /** An ISO time no later than a few minutes past {@code now}, or null when absent. */
    private @Nullable Instant time(JsonObject o, String name, String at) throws Refused {
        String s = text(o, name, at);
        if (s == null) {
            return null;
        }
        Instant t;
        try {
            t = Instant.parse(s);
        } catch (DateTimeParseException e) {
            throw new Refused(at + name + " is not a time");
        }
        if (t.isAfter(now.plus(CLOCK_SLACK))) {
            throw new Refused(at + name + " is in the future");
        }
        return t;
    }

    /** A name from the file, quoted, on one line and cut short. */
    private static String quote(@Nullable String s) {
        String line = Objects.toString(Json.oneLine(s), "");
        return "\"" + (line.length() > MAX_FIELD_SHOWN ? line.substring(0, MAX_FIELD_SHOWN) + "..." : line) + "\"";
    }
}
