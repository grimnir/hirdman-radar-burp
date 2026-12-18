package pro.hirdman.radar.burp;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.BodyReader;
import pro.hirdman.radar.model.HostNames;
import pro.hirdman.radar.model.ResultStore;

/**
 * Finds names under the domains of the results table in responses Burp already has: headers and the start of text bodies.
 * New names become Found rows marked "seen in responses". In Professional Burp's passive scanning hands the responses in
 * ({@link HarvestScanCheck}), in Community the plugin's response thread ({@link ResponseChecks}); Burp's proxy path never
 * waits for it. One pass of chars over the bytes and a few lookups per name; it sends nothing, never touches scope and
 * never asks a target for anything.
 */
public final class HostHarvest implements ResponseReader {

    /** New names taken from one response; the rest come with the next ones. */
    static final int PER_RESPONSE = 50;
    /** New names taken for one domain in a session, so a hostile page cannot flood the table. */
    static final int PER_DOMAIN = 2000;
    /** Headers beyond this are not read. */
    static final int HEAD_LIMIT = 64 * 1024;
    /** How stale the setting may be on the response path. */
    static final Duration SETTING_CACHE = Duration.ofSeconds(1);
    private static final int MAX_NAME = 253;
    private static final Set<MimeType> TEXT = Set.of(MimeType.HTML, MimeType.SCRIPT, MimeType.JSON, MimeType.CSS,
            MimeType.PLAIN_TEXT, MimeType.XML, MimeType.YAML, MimeType.SSE);

    private final ResultStore store;
    private final CachedFlag enabled;
    private final Map<String, AtomicInteger> perDomain = new ConcurrentHashMap<>();

    /** {@code enabled} is read at most once a second. */
    public HostHarvest(ResultStore store, BooleanSupplier enabled) {
        this.store = store;
        this.enabled = new CachedFlag(enabled, SETTING_CACHE);
    }

    @Override
    public boolean wants(HttpResponseReceived response) {
        return wanted(response);
    }

    private boolean wanted(HttpResponse response) {
        return enabled.get() && store.hasDomains() && !tooBig(response);
    }

    @Override
    public void accept(HttpResponseReceived response) {
        read(response);
    }

    /** One response, from the response thread in Community or from the passive scan check in Professional. */
    public void read(HttpResponse response) {
        if (!wanted(response)) {
            return;
        }
        ByteArray message = response.toByteArray();
        int bodyAt = response.bodyOffset();
        if (message.length() - (long) bodyAt > LoginWatch.MAX_BODY) {
            return;
        }
        Names names = new Names();
        int headEnd = Math.min(Math.min(bodyAt, message.length()), HEAD_LIMIT);
        if (headEnd > 0) {
            scan(message.subArray(0, headEnd).getBytes(), names);
        }
        if (!names.full() && bodyAt < message.length() && TEXT.contains(response.statedMimeType())) {
            scanBody(response, message, bodyAt, names);
        }
        add(names);
    }

    private void scanBody(HttpResponse response, ByteArray message, int from, Names names) {
        int to = (int) Math.min(message.length(), (long) from + LoginWatch.BODY_LIMIT);
        byte[] body = message.subArray(from, to).getBytes();
        String encoding = response.headerValue("Content-Encoding");
        if (encoding != null && !encoding.isBlank() && !encoding.strip().equalsIgnoreCase("identity")) {
            // Brotli and the rest are skipped.
            Optional<byte[]> plain = BodyReader.inflatePrefix(body, encoding, LoginWatch.BODY_LIMIT);
            if (plain.isEmpty()) {
                return;
            }
            body = plain.get();
        }
        scan(body, names);
    }

    private static boolean tooBig(HttpResponse response) {
        String length = response.headerValue("Content-Length");
        try {
            return length != null && Long.parseLong(length.strip()) > LoginWatch.MAX_BODY;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /** Names of one response by the table domain that owns them, in the order met, up to {@link #PER_RESPONSE} new ones. */
    private final class Names {
        final Map<String, List<String>> byDomain = new LinkedHashMap<>();
        final Set<String> met = new HashSet<>();
        int count;

        boolean full() {
            return count >= PER_RESPONSE;
        }

        void token(String lower) {
            if (full() || !met.add(lower)) {
                return;
            }
            String domain = owner(lower);
            if (domain == null) {
                return;
            }
            Optional<String> name = HostNames.normalize(lower);
            if (name.isEmpty() || !HostNames.isPublic(name.get()) || store.peek(name.get()).isPresent()) {
                return;
            }
            byDomain.computeIfAbsent(domain, d -> new ArrayList<>()).add(name.get());
            count++;
        }

        /** The most specific table domain the name is under, or null; the name itself being a table domain is not a find. */
        private @Nullable String owner(String name) {
            if (store.hasDomain(name)) {
                return null;
            }
            for (int dot = name.indexOf('.'); dot >= 0; dot = name.indexOf('.', dot + 1)) {
                if (store.hasDomain(name.substring(dot + 1))) {
                    return name.substring(dot + 1);
                }
            }
            return null;
        }
    }

    private void add(Names names) {
        names.byDomain.forEach((domain, hosts) -> {
            AtomicInteger used = perDomain.computeIfAbsent(domain, d -> new AtomicInteger());
            // Room is reserved first, so concurrent responses cannot pass the cap; what was not added is given back.
            int want = hosts.size();
            int before = used.getAndUpdate(n -> Math.min(PER_DOMAIN, n + want));
            int room = Math.min(want, PER_DOMAIN - before);
            if (room <= 0) {
                return;
            }
            List<String> added = store.foundSeen(domain, hosts.subList(0, room));
            used.addAndGet(added.size() - room);
        });
    }

    /**
     * One pass: runs of letters, digits, dots and hyphens that hold a dot are the candidates. Bytes are taken as Latin-1,
     * which keeps ASCII names exact whatever the page's charset. A run after "%" loses the two hex digits of the escape, one
     * after a backslash the u and four digits or the x and two of a JS escape, and a run that starts with a dot after "*" is a
     * wildcard and is dropped.
     */
    private void scan(byte[] bytes, Names names) {
        int n = bytes.length;
        int i = 0;
        while (i < n && !names.full()) {
            if (!isTokenByte(bytes[i])) {
                i++;
                continue;
            }
            int start = i;
            boolean dot = false;
            while (i < n && isTokenByte(bytes[i])) {
                dot |= bytes[i] == '.';
                i++;
            }
            if (dot) {
                candidate(bytes, start, i, names);
            }
        }
    }

    private void candidate(byte[] bytes, int start, int end, Names names) {
        int from = start;
        byte before = start > 0 ? bytes[start - 1] : 0;
        if (before == '%') {
            // Nested encoding: %252F is "%2F" encoded again, and so on.
            while (end - from > 4 && bytes[from] == '2' && bytes[from + 1] == '5') {
                from += 2;
            }
            if (end - from > 2 && isHex(bytes[from]) && isHex(bytes[from + 1])) {
                from += 2;
            }
        } else if (before == '\\') {
            from = afterEscape(bytes, from, end, start >= 2 && bytes[start - 2] == '\\');
        }
        if (from == start && bytes[from] == '.' && before == '*') {
            return;
        }
        while (from < end && bytes[from] == '.') {
            from++;
        }
        int to = end;
        while (to > from && bytes[to - 1] == '.') {
            to--;
        }
        if (to - from < 4 || to - from > MAX_NAME || !endsInTableLabel(bytes, from, to)) {
            return;
        }
        names.token(new String(bytes, from, to - from, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT));
    }

    /**
     * Past the escape letters of a JS or JSON string after a backslash: u and four hex digits, x and two, or one of
     * b f n r t v 0. A doubled backslash (a UNC path, \\\\nas.example.com) is no escape and keeps its first letter.
     */
    private static int afterEscape(byte[] bytes, int from, int end, boolean doubled) {
        if (doubled) {
            return from;
        }
        if (end - from > 5 && bytes[from] == 'u' && isHex(bytes[from + 1]) && isHex(bytes[from + 2]) && isHex(bytes[from + 3])
                && isHex(bytes[from + 4])) {
            return from + 5;
        }
        if (end - from > 3 && bytes[from] == 'x' && isHex(bytes[from + 1]) && isHex(bytes[from + 2])) {
            return from + 3;
        }
        if (end - from > 4 && "bfnrtv0".indexOf(bytes[from]) >= 0) {
            return from + 1;
        }
        return from;
    }

    /** Whether the name's last label is the last label of some table domain; compares bytes, allocates nothing. */
    private boolean endsInTableLabel(byte[] bytes, int from, int to) {
        int dot = to - 1;
        while (dot >= from && bytes[dot] != '.') {
            dot--;
        }
        int length = to - dot - 1;
        for (byte[] label : store.lastLabels()) {
            if (label.length == length && matches(bytes, dot + 1, label)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matches(byte[] bytes, int at, byte[] label) {
        for (int i = 0; i < label.length; i++) {
            if ((bytes[at + i] | 0x20) != label[i] && bytes[at + i] != label[i]) {
                return false;
            }
        }
        return true;
    }

    private static boolean isTokenByte(byte b) {
        return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '-';
    }

    private static boolean isHex(byte b) {
        return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
    }
}
