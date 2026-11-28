package pro.hirdman.radar.burp;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.RedirectionMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.BodyReader;
import pro.hirdman.radar.api.Reply;
import pro.hirdman.radar.api.Transport;

/**
 * Sends the plugin's requests through Burp's HTTP stack, so Burp's upstream proxy and network settings apply.
 * Burp does not check upstream certificates unless asked, so the server's certificate is checked while the setting is on.
 */
public final class BurpTransport implements Transport {

    private final Http http;
    private final Function<String, HttpRequest> fromUrl;
    private final Function<Duration, RequestOptions> options;
    private final BooleanSupplier verifyTls;
    private final BooleanSupplier off;
    private final Consumer<String> warn;
    private final AtomicBoolean warnedCredentials = new AtomicBoolean();
    private final AtomicBoolean warnedOther = new AtomicBoolean();
    private final OwnRequests own;

    /**
     * {@code off}: the project keeps everything in Burp, so nothing is sent, not even a job already running.
     * {@code warn} gets one note when Burp adds credentials, and one when it adds other headers, to the plugin's requests.
     * {@code own} tells of requests the handler dropped for credentials.
     */
    public BurpTransport(Http http, BooleanSupplier verifyTls, BooleanSupplier off, Consumer<String> warn, OwnRequests own) {
        this(http, HttpRequest::httpRequestFromUrl, BurpTransport::options, verifyTls, off, warn, own);
    }

    /** Burp's factories work only inside Burp, so tests pass their own. */
    BurpTransport(Http http, Function<String, HttpRequest> fromUrl, Function<Duration, RequestOptions> options,
            BooleanSupplier verifyTls, BooleanSupplier off, Consumer<String> warn, OwnRequests own) {
        this.http = http;
        this.fromUrl = fromUrl;
        this.options = options;
        this.verifyTls = verifyTls;
        this.off = off;
        this.warn = warn;
        this.own = own;
    }

    @Override
    public Reply send(String method, URI url, Map<String, String> headers, @Nullable String body, Duration timeout)
            throws IOException {
        if (off.getAsBoolean()) {
            throw new IOException("Private project: nothing is sent to the radar server");
        }
        HttpRequest request = fromUrl.apply(url.toString()).withMethod(method);
        for (Map.Entry<String, String> h : headers.entrySet()) {
            request = request.withHeader(h.getKey(), h.getValue());
        }
        if (body != null) {
            // Burp sets Content-Length from the body.
            request = request.withBody(body);
        }
        RequestOptions o = options.apply(timeout);
        if (verifyTls.getAsBoolean()) {
            o = o.withUpstreamTLSVerification();
        }
        long dropsBefore = own.drops();
        HttpRequestResponse sent;
        try {
            sent = http.sendRequest(request, o);
        } catch (RuntimeException e) {
            throwIfDropped(dropsBefore);
            throw new IOException("No response from " + url.getHost() + ": " + e.getMessage(), e);
        }
        HttpResponse response = sent == null ? null : sent.response();
        if (response == null || (own.drops() != dropsBefore && empty(response))) {
            throwIfDropped(dropsBefore);
            throw new IOException("No response from " + url.getHost());
        }
        checkSentHeaders(sent.request(), headers);
        Map<String, String> replyHeaders = new LinkedHashMap<>();
        String encoding = null;
        for (HttpHeader h : response.headers()) {
            replyHeaders.putIfAbsent(h.name(), h.value());
            if (encoding == null && h.name().equalsIgnoreCase("Content-Encoding")) {
                encoding = h.value();
            }
        }
        // Measured in place: body() would copy the whole answer first.
        if (response.toByteArray().length() - response.bodyOffset() > MAX_BODY) {
            throw new TooLarge();
        }
        // The bytes, not bodyToString: that one uses the charset Burp guesses, the server's JSON is UTF-8.
        return new Reply(response.statusCode(), replyHeaders, BodyReader.read(response.body().getBytes(), encoding));
    }

    /** A request the handler dropped has no answer; only a failed send is blamed on a drop, so a drop on another thread is harmless. */
    // A drop on another thread can turn a concurrent genuine failure into Altered; benign, the same rule would drop the retry.
    private void throwIfDropped(long dropsBefore) throws Altered {
        if (own.drops() != dropsBefore) {
            throw altered(own.lastCredentials());
        }
    }

    private static boolean empty(HttpResponse response) {
        return response.statusCode() == 0 || response.toByteArray().length() == 0;
    }

    private Altered altered(String names) {
        String message = "Burp added credentials to the radar request (" + names
                + "). Exclude the radar server from session handling rules.";
        if (warnedCredentials.compareAndSet(false, true)) {
            warn.accept("Hirdman Radar: " + message);
        }
        return new Altered(message);
    }

    /**
     * Burp's session handling rules and other extensions can add the target's cookies or tokens to any request it
     * sends. A request carrying such credentials is reported and its answer dropped, so the job stops instead of
     * sending them again. Other added headers, such as a bug bounty marker, are noted once and the request goes on.
     */
    private void checkSentHeaders(@Nullable HttpRequest sent, Map<String, String> ownHeaders) throws Altered {
        if (sent == null) {
            return;
        }
        Set<String> expected = new HashSet<>(CredentialHeaders.BURP_HEADERS);
        ownHeaders.keySet().forEach(k -> expected.add(k.toLowerCase(Locale.ROOT)));
        CredentialHeaders.Added added = CredentialHeaders.classify(sent.headers(), expected);
        if (!added.credentials().isEmpty()) {
            throw altered(String.join(", ", added.credentials()));
        }
        if (!added.other().isEmpty() && warnedOther.compareAndSet(false, true)) {
            warn.accept("Hirdman Radar: Burp added headers to the radar request (" + String.join(", ", added.other())
                    + "). They are sent to the radar server too.");
        }
    }

    private static RequestOptions options(Duration timeout) {
        return RequestOptions.requestOptions().withResponseTimeout(timeout.toMillis()).withRedirectionMode(RedirectionMode.NEVER);
    }
}
