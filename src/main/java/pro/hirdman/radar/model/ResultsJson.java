package pro.hirdman.radar.model;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.google.gson.stream.MalformedJsonException;
import java.io.IOException;
import java.io.StringReader;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.Json;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;

/**
 * Results as saved in the Burp project, one block per domain. A project file can come from anyone, so every row is checked
 * on load. From format 3 on, fields this code does not know are skipped and an unknown status loads as Not checked yet, so a
 * later plugin adds fields without a new format.
 */
public final class ResultsJson {

    // 3: a header for the domain, and a row with an unknown status is kept. 2: background and remediation are numbers into
    // "texts", one copy per distinct text. 1 kept them in each finding. Formats 1 and 2 are read only to move them to 3.
    static final int VERSION = 3;
    static final String UNREADABLE = "Hirdman Radar: saved results could not be read, starting empty";
    static final String NEWER = "Hirdman Radar: saved results are from a newer plugin, starting empty";
    /** One saved block past this many characters is not parsed: a project file can come from anyone. */
    static final int MAX_CHARS = 64 * 1024 * 1024;
    /** Rows a project loads in all; far more than any scan gives. */
    static final int MAX_ROWS = 100_000;
    /** The longest string a saved row may hold; issue texts are cut well below it. */
    static final int MAX_STRING = 20_000;

    private record SavedFinding(@Nullable String kind, @Nullable String severity, @Nullable String confidence,
            @Nullable String name, @Nullable String detail, @Nullable JsonElement background,
            @Nullable JsonElement remediation, @Nullable JsonElement review) {
    }

    private record SavedLogin(String kind, String label, String path) {
    }

    /** Own record, so renaming the server's BreachSource for the API does not change the project file. */
    private record SavedSource(@Nullable String name, @Nullable String date, int count) {
    }

    /** {@code wholeDomain} is written only when true. */
    private record SavedPrevious(int stealer, int work, int personal, long dbRecords, @Nullable String checkedAt,
            @Nullable JsonElement wholeDomain) {
    }

    /**
     * One host. New fields are optional: rows saved without them must still load. {@code replayed} is written only when true;
     * rows saved before it load as false. {@code previous} is left out when unknown; rows saved before it load without it.
     * {@code wholeDomain} (DB records count the whole domain) is written only when true; rows without it count the host alone.
     * {@code priority} (0 to 3, the server's word on the subdomain) is left out when the server sent none. {@code triage} (the
     * status name) and {@code note} are written only when the row is not New without a note; a value of any other kind loads as
     * the default, so a damaged field does not lose the row.
     */
    private record Row(String host, String domain, String status, int stealer, int work, int personal, long dbRecords,
            List<SavedFinding> findings, @Nullable String checkedAt, List<SavedSource> sources, @Nullable SavedLogin login,
            @Nullable Boolean replayed, @Nullable SavedPrevious previous, @Nullable JsonElement wholeDomain,
            @Nullable JsonElement priority, @Nullable JsonElement triage, @Nullable JsonElement note) {
    }

    /** The domain card of the last scan; every part is optional. */
    private record SavedCard(@Nullable Long emails, @Nullable Long urls, @Nullable String risk, @Nullable Integer found,
            @Nullable Integer checked) {
    }

    /** What the block knows about its domain as a whole: the card of its last scan, with the domain it belongs to. */
    private record Header(@Nullable String domain, @Nullable SavedCard card, @Nullable List<SavedEntry> history) {
    }

    /** One finished check of the domain: numbers and a date. */
    private record SavedEntry(String at, int hosts, int leaks, int high, long stealer, long work, long personal, long dbRecords) {
    }

    private record Saved(int v, Header header, List<String> texts, List<Row> hosts) {
    }

    private ResultsJson() {
    }

    public static String write(ResultStore store) {
        return write(store.all());
    }

    public static String write(Collection<HostResult> rows) {
        return write(rows, null);
    }

    /** One domain's rows with the card of its last scan, if there is one. */
    public static String write(Collection<HostResult> rows, @Nullable DomainCard card) {
        return write(rows, card, DomainHistory.EMPTY);
    }

    /** One domain's rows with the card of its last scan and the totals of its last checks, if there are any. */
    public static String write(Collection<HostResult> rows, @Nullable DomainCard card, DomainHistory history) {
        Map<String, Integer> texts = new LinkedHashMap<>();
        List<Row> hosts = new ArrayList<>();
        for (HostResult r : rows) {
            List<SavedFinding> findings = r.findings().stream().map(f -> new SavedFinding(f.kind(), f.severity(),
                    f.confidence(), f.name(), f.detail(), number(texts, f.background()), number(texts, f.remediation()),
                    number(texts, f.review()))).toList();
            hosts.add(new Row(r.host(), r.domain(), r.status().name(), r.stealer(), r.work(), r.personal(), r.dbRecords(),
                    findings, r.checkedAt() == null ? null : r.checkedAt().toString(),
                    r.sources().stream().map(s -> new SavedSource(s.name(), s.date(), s.count())).toList(),
                    r.login() == null ? null : new SavedLogin(r.login().kind().name(), r.login().label(), r.login().path()),
                    r.replayed() ? Boolean.TRUE : null, saved(r.previous()), r.wholeDomain() ? new JsonPrimitive(true) : null,
                    r.priority() == null ? null : new JsonPrimitive(r.priority()),
                    r.triage().status() == Triage.Status.NEW ? null : new JsonPrimitive(r.triage().status().name()),
                    r.triage().note().isEmpty() ? null : new JsonPrimitive(r.triage().note())));
        }
        DomainCard kept = card == null || card.isEmpty() ? null : card;
        List<SavedEntry> saved = history.entries().stream().map(e -> new SavedEntry(e.at().toString(), e.hosts(), e.leaks(),
                e.high(), e.stealer(), e.work(), e.personal(), e.dbRecords())).toList();
        Header header = hosts.isEmpty() || (kept == null && saved.isEmpty()) ? new Header(null, null, null)
                : new Header(rows.iterator().next().domain(),
                        kept == null ? null : new SavedCard(kept.emails(), kept.urls(), kept.risk(), kept.found(), kept.checked()),
                        saved.isEmpty() ? null : saved);
        return Json.GSON.toJson(new Saved(VERSION, header, List.copyOf(texts.keySet()), hosts));
    }

    private static @Nullable SavedPrevious saved(HostResult.@Nullable Previous p) {
        return p == null ? null : new SavedPrevious(p.stealer(), p.work(), p.personal(), p.dbRecords(),
                p.checkedAt() == null ? null : p.checkedAt().toString(), p.wholeDomain() ? new JsonPrimitive(true) : null);
    }

    private static HostResult.@Nullable Previous restored(@Nullable SavedPrevious p) {
        return p == null ? null
                : new HostResult.Previous(p.stealer(), p.work(), p.personal(), p.dbRecords(), instant(p.checkedAt()),
                        truth(p.wholeDomain()));
    }

    private static List<BreachSource> restored(@Nullable List<SavedSource> sources) {
        return sources == null ? List.of() : sources.stream().filter(Objects::nonNull)
                .map(s -> new BreachSource(s.name(), s.date(), s.count())).toList();
    }

    private static @Nullable JsonElement number(Map<String, Integer> texts, @Nullable String text) {
        return text == null ? null : new JsonPrimitive(texts.computeIfAbsent(text, t -> texts.size()));
    }

    /** Never throws: unreadable data gives an empty store and one line in {@code errors}. */
    public static ResultStore read(@Nullable String json, Consumer<String> errors) {
        ResultStore store = new ResultStore();
        readInto(store, json, errors);
        return store;
    }

    /** Adds the saved rows to {@code store}, up to {@link #MAX_ROWS} in the store. Never throws; problems go to {@code errors}. */
    public static void readInto(ResultStore store, @Nullable String json, Consumer<String> errors) {
        readInto(store, json, errors, null, MAX_CHARS, MAX_ROWS);
    }

    /**
     * {@link #readInto(ResultStore, String, Consumer)} for the block saved under {@code domain}: a header that names another
     * domain gives no card and no history, so it cannot overwrite that domain's own. Null takes any header, as for a block
     * of an older version that holds no header.
     */
    public static void readInto(ResultStore store, @Nullable String json, Consumer<String> errors, @Nullable String domain) {
        readInto(store, json, errors, domain, MAX_CHARS, MAX_ROWS);
    }

    static void readInto(ResultStore store, @Nullable String json, Consumer<String> errors, int maxChars, int maxRows) {
        readInto(store, json, errors, null, maxChars, maxRows);
    }

    private static void readInto(ResultStore store, @Nullable String json, Consumer<String> errors, @Nullable String domain,
            int maxChars, int maxRows) {
        if (json == null || json.isBlank()) {
            return;
        }
        if (json.length() > maxChars) {
            errors.accept("Hirdman Radar: saved results are too large to load (" + json.length() + " characters), starting empty");
            return;
        }
        Block block = new Block(maxRows - store.size());
        try {
            block.read(json);
        } catch (IOException | RuntimeException e) {
            errors.accept(UNREADABLE);
            return;
        }
        if (block.version > VERSION) {
            errors.accept(NEWER);
            return;
        }
        if (block.version < 1 || !block.hostsArray) {
            errors.accept(UNREADABLE);
            return;
        }
        block.rows.forEach(store::put);
        block.header.filter(h -> domain == null || domain.equals(h.domain())).ifPresent(h -> {
            DomainCard card = h.card();
            if (card != null) {
                store.restoreCards(Map.of(h.domain(), card));
            }
            store.restoreHistories(Map.of(h.domain(), h.history()));
        });
        if (block.skipped > 0) {
            errors.accept("Hirdman Radar: skipped " + block.skipped + " saved rows that could not be read");
        }
        if (block.full) {
            errors.accept("Hirdman Radar: the project holds more saved rows than the plugin loads (" + maxRows
                    + "), the rest were left out");
        }
    }

    /**
     * One saved block, read as a stream: the text is never held as a tree, only one row at a time. The plugin writes v,
     * texts, hosts in that order and its rows are read in one pass; rows that come before their version or texts are read in
     * a second pass. Rows are kept until the whole block has been read, so a broken block adds none. Reading stops at the
     * row limit.
     */
    private static final class Block {

        private final int room;
        int version = -1;
        private @Nullable List<String> texts;
        /** How many "hosts" keys the block has; the last one counts, as in any JSON reader. */
        private int hostsKeys;
        boolean hostsArray;
        /** Whether {@link #rows} came from the last hosts list, with the version and texts that are final. */
        private boolean rowsRead;
        final List<HostResult> rows = new ArrayList<>();
        Optional<Headed> header = Optional.empty();
        int skipped;
        boolean full;

        Block(int room) {
            this.room = room;
        }

        void read(String json) throws IOException {
            JsonReader in = reader(json);
            if (in.peek() != JsonToken.BEGIN_OBJECT) {
                throw new MalformedJsonException("not an object");
            }
            in.beginObject();
            while (in.hasNext()) {
                String name = in.nextName();
                switch (name) {
                    case "v" -> {
                        version = in.peek() == JsonToken.NUMBER ? index(in.nextString()) : skip(in);
                        rowsRead = false;
                    }
                    case "texts" -> {
                        texts = texts(in);
                        rowsRead = false;
                    }
                    case "header" -> header = header(in);
                    case "hosts" -> {
                        hostsKeys++;
                        hostsArray = in.peek() == JsonToken.BEGIN_ARRAY;
                        rowsRead = hostsArray && readable() && texts != null;
                        if (rowsRead) {
                            readRows(in);
                            if (full) {
                                return;
                            }
                        } else {
                            in.skipValue();
                        }
                    }
                    default -> in.skipValue();
                }
            }
            in.endObject();
            if (in.peek() != JsonToken.END_DOCUMENT) {
                throw new MalformedJsonException("more after the block");
            }
            if (!rowsRead && hostsArray && readable()) {
                again(json);
            }
        }

        private boolean readable() {
            return version >= 1 && version <= VERSION;
        }

        /** The second pass: straight to the last hosts list, now that the version and texts are known. */
        private void again(String json) throws IOException {
            JsonReader in = reader(json);
            in.beginObject();
            int seen = 0;
            while (in.hasNext()) {
                if (in.nextName().equals("hosts") && ++seen == hostsKeys) {
                    readRows(in);
                    return;
                }
                in.skipValue();
            }
        }

        private void readRows(JsonReader in) throws IOException {
            rows.clear();
            skipped = 0;
            List<String> known = texts == null ? List.of() : texts;
            in.beginArray();
            while (in.hasNext()) {
                boolean[] tooLong = {false};
                JsonElement el = element(in, tooLong);
                Optional<HostResult> row = tooLong[0] ? Optional.empty() : row(el, known, version >= 3);
                if (row.isEmpty()) {
                    skipped++;
                } else if (rows.size() >= room) {
                    full = true;
                    return;
                } else {
                    rows.add(row.get());
                }
            }
            in.endArray();
        }
    }

    /** What a header says about its domain: the card of the last scan and the totals of the last checks, each optional. */
    private record Headed(String domain, @Nullable DomainCard card, DomainHistory history) {
    }

    /**
     * The card of a header, read as a stream so a large header costs nothing; empty when there is none or it is not one: the
     * header of a later plugin may say more.
     */
    private static Optional<Headed> header(JsonReader in) throws IOException {
        if (in.peek() != JsonToken.BEGIN_OBJECT) {
            in.skipValue();
            return Optional.empty();
        }
        String domain = null;
        DomainCard card = null;
        DomainHistory history = DomainHistory.EMPTY;
        in.beginObject();
        while (in.hasNext()) {
            String name = in.nextName();
            if (name.equals("history") && in.peek() == JsonToken.BEGIN_ARRAY) {
                history = history(in);
            } else if (name.equals("domain") && in.peek() == JsonToken.STRING) {
                String d = in.nextString();
                domain = d.length() <= MAX_STRING ? d : null;
            } else if (name.equals("card") && in.peek() == JsonToken.BEGIN_OBJECT) {
                card = card(in);
            } else {
                in.skipValue();
            }
        }
        in.endObject();
        Optional<String> normal = domain == null ? Optional.empty() : HostNames.normalize(domain);
        DomainCard kept = card == null || card.isEmpty() ? null : card;
        return normal.isEmpty() || (kept == null && history.isEmpty()) ? Optional.empty()
                : Optional.of(new Headed(normal.get(), kept, history));
    }

    /** The saved checks, each one that reads; a value that is no check is skipped, the last {@link DomainHistory#MAX} are kept. */
    private static DomainHistory history(JsonReader in) throws IOException {
        DomainHistory history = DomainHistory.EMPTY;
        in.beginArray();
        while (in.hasNext()) {
            if (in.peek() != JsonToken.BEGIN_OBJECT) {
                in.skipValue();
                continue;
            }
            Instant at = null;
            Long[] n = new Long[7];
            in.beginObject();
            while (in.hasNext()) {
                switch (in.nextName()) {
                    case "at" -> {
                        if (in.peek() == JsonToken.STRING) {
                            at = parsed(in.nextString());
                        } else {
                            in.skipValue();
                        }
                    }
                    case "hosts" -> n[0] = count(in);
                    case "leaks" -> n[1] = count(in);
                    case "high" -> n[2] = count(in);
                    case "stealer" -> n[3] = count(in);
                    case "work" -> n[4] = count(in);
                    case "personal" -> n[5] = count(in);
                    case "db_records" -> n[6] = count(in);
                    default -> in.skipValue();
                }
            }
            in.endObject();
            if (at != null && Arrays.stream(n).allMatch(Objects::nonNull)) {
                history = history.with(new DomainHistory.Entry(at, (int) Math.min(n[0], Integer.MAX_VALUE),
                        (int) Math.min(n[1], Integer.MAX_VALUE), (int) Math.min(n[2], Integer.MAX_VALUE), n[3], n[4], n[5], n[6]));
            }
        }
        in.endArray();
        return history;
    }

    private static @Nullable Instant parsed(String s) {
        try {
            return Instant.parse(s);
        } catch (DateTimeParseException e) {
            return null;
        }
    }


    private static DomainCard card(JsonReader in) throws IOException {
        Long emails = null;
        Long urls = null;
        Long found = null;
        Long checked = null;
        String risk = null;
        in.beginObject();
        while (in.hasNext()) {
            switch (in.nextName()) {
                case "emails" -> emails = count(in);
                case "urls" -> urls = count(in);
                case "found" -> found = count(in);
                case "checked" -> checked = count(in);
                case "risk" -> {
                    if (in.peek() == JsonToken.STRING) {
                        String r = in.nextString();
                        risk = r.length() <= MAX_STRING ? Json.oneLine(r) : null;
                    } else {
                        in.skipValue();
                    }
                }
                default -> in.skipValue();
            }
        }
        in.endObject();
        return new DomainCard(emails, urls, risk, found == null ? null : (int) Math.min(found, Integer.MAX_VALUE),
                checked == null ? null : (int) Math.min(checked, Integer.MAX_VALUE));
    }

    /** A saved count: plain digits only, so signs, fractions, exponents and quoted numbers are no count. */
    private static @Nullable Long count(JsonReader in) throws IOException {
        if (in.peek() != JsonToken.NUMBER) {
            in.skipValue();
            return null;
        }
        String n = in.nextString();
        return n.matches("\\d{1,15}") ? Long.valueOf(n) : null;
    }

    /** Lenient on purpose: the plugin wrote this data itself, and a soft reader keeps older data loading. */
    private static JsonReader reader(String json) {
        JsonReader in = new JsonReader(new StringReader(json));
        in.setStrictness(Strictness.LENIENT);
        return in;
    }

    private static int skip(JsonReader in) throws IOException {
        in.skipValue();
        return -1;
    }

    /** The shared texts; one past {@link #MAX_STRING}, or not a string, is no text. */
    private static List<String> texts(JsonReader in) throws IOException {
        if (in.peek() != JsonToken.BEGIN_ARRAY) {
            in.skipValue();
            return List.of();
        }
        List<String> out = new ArrayList<>();
        in.beginArray();
        while (in.hasNext()) {
            if (in.peek() == JsonToken.STRING) {
                String s = in.nextString();
                out.add(s.length() <= MAX_STRING ? s : null);
            } else {
                in.skipValue();
                out.add(null);
            }
        }
        in.endArray();
        return out;
    }

    /**
     * One value as a small tree. A string or name longer than {@link #MAX_STRING} sets {@code tooLong[0]}, and the rest of the
     * value is then skipped unread. The reader's nesting limit bounds the depth.
     */
    private static JsonElement element(JsonReader in, boolean[] tooLong) throws IOException {
        if (tooLong[0]) {
            in.skipValue();
            return JsonNull.INSTANCE;
        }
        return switch (in.peek()) {
            case BEGIN_ARRAY -> array(in, tooLong);
            case BEGIN_OBJECT -> object(in, tooLong);
            case STRING -> {
                String s = in.nextString();
                tooLong[0] = s.length() > MAX_STRING;
                yield new JsonPrimitive(s);
            }
            // A number keeps its text as written, so "1E0" is no plain index.
            default -> JsonParser.parseReader(in);
        };
    }

    private static JsonArray array(JsonReader in, boolean[] tooLong) throws IOException {
        JsonArray a = new JsonArray();
        in.beginArray();
        while (in.hasNext()) {
            a.add(element(in, tooLong));
        }
        in.endArray();
        return a;
    }

    private static JsonObject object(JsonReader in, boolean[] tooLong) throws IOException {
        JsonObject o = new JsonObject();
        in.beginObject();
        while (in.hasNext()) {
            String name = in.nextName();
            tooLong[0] |= name.length() > MAX_STRING;
            o.add(name, element(in, tooLong));
        }
        in.endObject();
        return o;
    }

    /** {@code tolerant}: an unknown status loads as {@link HostStatus#FOUND} instead of losing the row. */
    private static Optional<HostResult> row(JsonElement el, List<String> texts, boolean tolerant) {
        if (!el.isJsonObject()) {
            return Optional.empty();
        }
        Row r;
        try {
            r = Json.GSON.fromJson(el, Row.class);
        } catch (RuntimeException e) {
            return Optional.empty();
        }
        Optional<String> host = HostNames.normalize(r.host());
        Optional<String> domain = HostNames.normalize(r.domain());
        Optional<HostStatus> status = tolerant && r.status() != null
                ? Optional.of(status(r.status()).orElse(HostStatus.FOUND)) : status(r.status());
        if (host.isEmpty() || domain.isEmpty() || status.isEmpty() || !HostNames.within(host.get(), domain.get())) {
            return Optional.empty();
        }
        LoginPage login = r.login() == null ? null
                : LoginPage.restore(r.login().kind(), r.login().label(), r.login().path()).orElse(null);
        // A host never checked has nothing to compare with.
        HostResult.Previous previous = status.get() == HostStatus.FOUND ? null : restored(r.previous());
        // Rows without a successful check carry no numbers, whatever the file says.
        if (status.get() == HostStatus.FOUND || status.get() == HostStatus.NOT_CHECKED) {
            return Optional.of(HostResult.withoutCounts(host.get(), domain.get(), status.get(), instant(r.checkedAt()))
                    .withLogin(login).withPrevious(previous).withPriority(priority(r.priority())).withTriage(triage(r)));
        }
        List<Finding> findings = r.findings() == null ? List.of() : r.findings().stream().filter(Objects::nonNull)
                .map(f -> new Finding(f.kind(), f.severity(), f.confidence(), f.name(), f.detail(),
                        text(f.background(), texts), text(f.remediation(), texts), text(f.review(), texts)))
                .toList();
        return Optional.of(new HostResult(host.get(), domain.get(), status.get(), Math.max(0, r.stealer()),
                Math.max(0, r.work()), Math.max(0, r.personal()), Math.max(0, r.dbRecords()), findings, instant(r.checkedAt()),
                restored(r.sources()), login, Boolean.TRUE.equals(r.replayed()), previous, truth(r.wholeDomain()),
                priority(r.priority()), triage(r)));
    }

    /** The saved status and note; a field that is not a string is the default. */
    private static Triage triage(Row r) {
        return new Triage(Triage.Status.parse(string(r.triage())), Objects.toString(string(r.note()), ""));
    }

    private static @Nullable String string(@Nullable JsonElement e) {
        return e instanceof JsonPrimitive p && p.isString() ? p.getAsString() : null;
    }

    /** A saved flag: true only for a JSON true; anything else, from a later plugin or a damaged file, is false. */
    private static boolean truth(@Nullable JsonElement e) {
        return e instanceof JsonPrimitive p && p.isBoolean() && p.getAsBoolean();
    }

    /** The saved priority: a plain digit 0 to 3, anything else is no priority. */
    private static @Nullable Integer priority(@Nullable JsonElement e) {
        int p = index(e);
        return p >= 0 && p <= HostResult.MAX_PRIORITY ? p : null;
    }

    /** A version or a text number: plain digits only, so exponents, fractions and huge values give -1. */
    private static int index(@Nullable JsonElement e) {
        return e instanceof JsonPrimitive p && p.isNumber() ? index(p.getAsString()) : -1;
    }

    private static int index(String number) {
        return number.matches("\\d{1,9}") ? Integer.parseInt(number) : -1;
    }

    /** The text itself (version 1) or its number in {@code texts}; anything else is no text. */
    private static @Nullable String text(@Nullable JsonElement e, List<String> texts) {
        if (e instanceof JsonPrimitive p && p.isString()) {
            return p.getAsString();
        }
        int i = index(e);
        return i >= 0 && i < texts.size() ? texts.get(i) : null;
    }

    private static Optional<HostStatus> status(@Nullable String name) {
        for (HostStatus s : HostStatus.values()) {
            if (s.name().equals(name)) {
                return Optional.of(s);
            }
        }
        return Optional.empty();
    }

    private static @Nullable Instant instant(@Nullable String s) {
        if (s == null) {
            return null;
        }
        try {
            Instant t = Instant.parse(s);
            // A check time far in the future would keep the host from ever being checked again, so it counts as now.
            Instant now = Instant.now();
            return t.isAfter(now.plus(Duration.ofMinutes(5))) ? now : t;
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
