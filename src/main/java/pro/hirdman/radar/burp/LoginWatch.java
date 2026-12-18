package pro.hirdman.radar.burp;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.BodyReader;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.ResultStore;

/**
 * Notes login pages of hosts the plugin has a row for, from responses Burp already has. {@link #wants} runs on Burp's thread,
 * the rest on the plugin's response thread ({@link ResponseChecks}). A body is read only for a host without any login page
 * yet, only for HTML and only its start (inflated first when it is gzip or deflate). Nothing is sent anywhere.
 */
public final class LoginWatch implements ResponseReader {

    static final int BODY_LIMIT = 512 * 1024;
    /** No login page is this big; a bigger response is not touched at all. */
    static final long MAX_BODY = 8L * 1024 * 1024;
    /** Bodies searched on one host without finding a password field, after which its pages are no longer read. */
    static final int SCANS_PER_HOST = 30;
    /** Linear on any body: no window after "<input" that a hostile page could repeat. Matches script setting type too. */
    private static final Pattern PASSWORD_FIELD = Pattern.compile("(?i)type\\s*=\\s*[\"']?password");

    private final ResultStore store;
    private final Map<String, AtomicInteger> scans = new ConcurrentHashMap<>();

    public LoginWatch(ResultStore store) {
        this.store = store;
    }

    /** A host with a row and no known product path yet: a better login page may still come. */
    @Override
    public boolean wants(HttpResponseReceived response) {
        HttpRequest request = response.initiatingRequest();
        if (request == null || request.httpService() == null || tooBig(response.headerValue("Content-Length"))) {
            return false;
        }
        Optional<HostResult> row = store.peek(request.httpService().host());
        if (row.isEmpty()) {
            return false;
        }
        LoginPage known = row.get().login();
        return known == null || known.kind() != LoginPage.Kind.KNOWN_PATH;
    }

    @Override
    public void accept(HttpResponseReceived response) {
        HttpRequest request = response.initiatingRequest();
        if (request == null || request.httpService() == null) {
            return;
        }
        String host = request.httpService().host();
        Optional<HostResult> row = store.peek(host);
        if (row.isEmpty()) {
            return;
        }
        LoginPage known = row.get().login();
        if (known != null && known.kind() == LoginPage.Kind.KNOWN_PATH) {
            return;
        }
        int status = response.statusCode();
        LoginPage.detect(request.pathWithoutQuery(), status, response::headerValue,
                        () -> known == null && budgetLeft(row.get().host()) && html(response) && readable(response)
                                && withinBudget(row.get().host()) && passwordField(response))
                .ifPresent(p -> store.noteLogin(host, p));
    }

    /**
     * The type the headers state decides: HTML goes on, any other explicit type is out without asking Burp to guess. Only a
     * page whose headers say nothing clear (none, unrecognized, ambiguous) gets Burp's own call.
     */
    static boolean html(HttpResponse response) {
        MimeType stated = response.statedMimeType();
        if (stated == MimeType.HTML) {
            return true;
        }
        return (stated == MimeType.UNRECOGNIZED || stated == MimeType.NONE || stated == MimeType.AMBIGUOUS)
                && response.mimeType() == MimeType.HTML;
    }

    /** A body that can be searched: not compressed, or gzip or deflate. Brotli and the rest are skipped before any budget is spent. */
    private static boolean readable(HttpResponse response) {
        String encoding = response.headerValue("Content-Encoding");
        return encoding == null || encoding.isBlank() || isInflatable(encoding) || encoding.strip().equalsIgnoreCase("identity");
    }

    private static boolean isInflatable(String encoding) {
        String e = encoding.strip().toLowerCase(Locale.ROOT);
        return e.equals("gzip") || e.equals("x-gzip") || e.equals("deflate");
    }

    /** Whether the host still has body reads left; does not use one up. */
    private boolean budgetLeft(String host) {
        AtomicInteger scanned = scans.get(host);
        return scanned == null || scanned.get() < SCANS_PER_HOST;
    }

    /** Counts one more body read on the host, up to the budget, and says whether this one is still within it. */
    private boolean withinBudget(String host) {
        AtomicInteger scanned = scans.computeIfAbsent(host, h -> new AtomicInteger());
        return scanned.getAndUpdate(n -> Math.min(n + 1, SCANS_PER_HOST)) < SCANS_PER_HOST;
    }

    /** Searches the body in place: body() would copy the whole message first. The cheap word search spares the regex. */
    static boolean passwordField(HttpResponse response) {
        if (tooBig(response.headerValue("Content-Length"))) {
            return false;
        }
        ByteArray message = response.toByteArray();
        int from = response.bodyOffset();
        if (message.length() - from > MAX_BODY) {
            return false;
        }
        int to = (int) Math.min(message.length(), (long) from + BODY_LIMIT);
        String encoding = response.headerValue("Content-Encoding");
        if (encoding != null && isInflatable(encoding)) {
            return from < to && inflatedHasPasswordField(message.subArray(from, to).getBytes(), encoding);
        }
        return from < to && message.indexOf("password", false, from, to) >= 0 && message.indexOf(PASSWORD_FIELD, from, to) >= 0;
    }

    /** The compressed start of the body, inflated to at most {@link #BODY_LIMIT}: the same search as on a plain body. */
    private static boolean inflatedHasPasswordField(byte[] compressed, String encoding) {
        Optional<byte[]> plain = BodyReader.inflatePrefix(compressed, encoding, BODY_LIMIT);
        return plain.isPresent() && PASSWORD_FIELD.matcher(new String(plain.get(), StandardCharsets.ISO_8859_1)).find();
    }

    private static boolean tooBig(@Nullable String contentLength) {
        try {
            return contentLength != null && Long.parseLong(contentLength.strip()) > MAX_BODY;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
