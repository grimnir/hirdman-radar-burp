package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.BodyReaderTest;
import pro.hirdman.radar.api.Reply;
import pro.hirdman.radar.api.Transport;

class BurpTransportTest {

    static final URI JOBS = URI.create("https://scan.hirdman.pro/api/v1/jobs");

    final List<String> calls = new ArrayList<>();
    final RequestOptions verified = fake(RequestOptions.class, Map.of());
    final RequestOptions options = fake(RequestOptions.class, Map.of("withUpstreamTLSVerification", verified));
    final AtomicReference<Object> sentOptions = new AtomicReference<>();
    boolean verify;
    boolean off;
    final AtomicReference<HttpRequest> request = new AtomicReference<>();
    final AtomicReference<Object> answer = new AtomicReference<>();
    final AtomicReference<Duration> timeout = new AtomicReference<>();
    final List<String> warnings = new ArrayList<>();

    final Http http = fake(Http.class, (m, a) -> {
        calls.add("send " + (a[0] == request.get()) + " " + (a.length > 1 && a[1] == options));
        sentOptions.set(a.length > 1 ? a[1] : null);
        Object x = answer.get();
        if (x instanceof RuntimeException e) {
            throw e;
        }
        return x;
    });

    final OwnRequests own = new OwnRequests(() -> "https://scan.hirdman.pro");
    final BurpTransport transport = new BurpTransport(http, url -> {
        calls.add("url " + url);
        request.set(fake(HttpRequest.class, (m, a) -> {
            calls.add(m + " " + String.join(" ", List.of(a).stream().map(String::valueOf).toList()));
            return request.get();
        }));
        return request.get();
    }, d -> {
        timeout.set(d);
        return options;
    }, () -> verify, () -> off, warnings::add, own);

    @Test
    void nothingIsSentWhileTheProjectIsOff() {
        off = true;
        IOException e = assertThrows(IOException.class,
                () -> transport.send("GET", java.net.URI.create("https://scan.hirdman.pro/api/v1/meta"), Map.of(), null, Duration.ofSeconds(5)));
        assertEquals("Private project: nothing is sent to the radar server", e.getMessage());
        assertEquals(List.of(), calls);
    }

    static HttpHeader header(String name, String value) {
        return fake(HttpHeader.class, Map.of("name", name, "value", value));
    }

    static HttpRequestResponse response(int status, List<HttpHeader> headers, String body) {
        return response(status, headers, body, List.of(header("Host", "scan.hirdman.pro")));
    }

    /** {@code sentHeaders}: the request as Burp sent it, after its session rules and other extensions. */
    static HttpRequestResponse response(int status, List<HttpHeader> headers, String body, List<HttpHeader> sentHeaders) {
        return response(status, headers, body.getBytes(StandardCharsets.UTF_8), sentHeaders);
    }

    /** The answer as raw bytes: the transport reads those, not Burp's own text of them. */
    static HttpRequestResponse response(int status, List<HttpHeader> headers, byte[] body, List<HttpHeader> sentHeaders) {
        HttpResponse r = fake(HttpResponse.class, Map.of("statusCode", (short) status, "headers", headers,
                "body", fake(ByteArray.class, Map.of("getBytes", body)),
                "toByteArray", fake(ByteArray.class, Map.of("length", body.length)), "bodyOffset", 0));
        Map<String, Object> rr = new LinkedHashMap<>();
        rr.put("response", r);
        rr.put("request", fake(HttpRequest.class, Map.of("headers", sentHeaders)));
        return fake(HttpRequestResponse.class, rr);
    }

    @Test
    void sendsMethodHeadersAndBodyThroughBurp() throws IOException {
        answer.set(response(202, List.of(header("Content-Type", "application/json"), header("X-Seen", "1"), header("x-seen", "2")),
                "{\"job_id\":\"j1\"}"));
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json");
        headers.put("User-Agent", "HirdmanRadar/0.1.0");
        Reply r = transport.send("POST", JOBS, headers, "{\"domain\":\"example.com\"}", Duration.ofSeconds(30));
        assertEquals(List.of("url https://scan.hirdman.pro/api/v1/jobs", "withMethod POST", "withHeader Content-Type application/json",
                "withHeader User-Agent HirdmanRadar/0.1.0", "withBody {\"domain\":\"example.com\"}", "send true true"), calls);
        assertEquals(Duration.ofSeconds(30), timeout.get());
        assertEquals(new Reply(202, Map.of("content-type", "application/json", "x-seen", "1"), "{\"job_id\":\"j1\"}"), r);
    }

    @Test
    void aRepeatedHeaderKeepsItsFirstValue() throws IOException {
        answer.set(response(429, List.of(header("Retry-After", "7"), header("Retry-After", "9")), ""));
        Reply r = transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(1));
        assertEquals("7", r.header("retry-after").orElseThrow());
    }

    @Test
    void theCertificateIsVerifiedWhileTheSettingIsOn() throws IOException {
        answer.set(response(200, List.of(), "{}"));
        verify = true;
        transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5));
        assertSame(verified, sentOptions.get());
        verify = false;
        transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5));
        assertSame(options, sentOptions.get());
    }

    @Test
    void getSendsNoBody() throws IOException {
        answer.set(response(200, List.of(), "{}"));
        transport.send("GET", URI.create("https://scan.hirdman.pro/api/v1/meta"), Map.of(), null, Duration.ofSeconds(15));
        assertEquals(List.of("url https://scan.hirdman.pro/api/v1/meta", "withMethod GET", "send true true"), calls);
    }

    @Test
    void noResponseIsNoAnswer() {
        Map<String, Object> none = new LinkedHashMap<>();
        none.put("response", null);
        answer.set(fake(HttpRequestResponse.class, none));
        IOException e = assertThrows(IOException.class, () -> transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(1)));
        assertEquals("No response from scan.hirdman.pro", e.getMessage());
        answer.set(null);
        assertThrows(IOException.class, () -> transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(1)));
    }

    @Test
    void aBurpErrorIsNoAnswer() {
        IllegalStateException boom = new IllegalStateException("network down");
        answer.set(boom);
        IOException e = assertThrows(IOException.class, () -> transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(1)));
        assertEquals("No response from scan.hirdman.pro: network down", e.getMessage());
        assertSame(boom, e.getCause());
    }

    @Test
    void anAnswerOverTheCapIsRefusedBeforeItBecomesText() {
        // No body answer: reading the body would fail the test with another exception.
        HttpResponse r = fake(HttpResponse.class, Map.of("statusCode", (short) 200, "headers", List.of(),
                "toByteArray", fake(ByteArray.class, Map.of("length", Transport.MAX_BODY + 101)), "bodyOffset", 100));
        Map<String, Object> rr = new LinkedHashMap<>();
        rr.put("response", r);
        rr.put("request", null);
        answer.set(fake(HttpRequestResponse.class, rr));
        assertThrows(Transport.TooLarge.class, () -> transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)));
    }

    static final List<HttpHeader> SENT_AS_ASKED = List.of(header("Host", "scan.hirdman.pro"),
            header("User-Agent", "HirdmanRadar/0.1.0"), header("Accept", "application/json"),
            header("Content-Type", "application/json"), header("Content-Length", "22"), header("Connection", "close"));

    static Map<String, String> ownHeaders() {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("User-Agent", "HirdmanRadar/0.1.0");
        h.put("Accept", "application/json");
        h.put("Content-Type", "application/json");
        return h;
    }

    @Test
    void aRequestSentAsAskedPasses() throws IOException {
        answer.set(response(202, List.of(), "{\"job_id\":\"j1\"}", SENT_AS_ASKED));
        assertEquals(202, transport.send("POST", JOBS, ownHeaders(), "{\"domain\":\"example.com\"}", Duration.ofSeconds(30))
                .status());
        assertEquals(List.of(), warnings);
    }

    @Test
    void credentialHeadersBurpAddedStopTheRequestAndAreLoggedOnce() {
        // A session handling rule for every URL would send the client's token to the radar server.
        List<HttpHeader> sent = new ArrayList<>(SENT_AS_ASKED);
        sent.add(header("cookie", "session=abc"));
        sent.add(header("X-Forwarded-For", "10.0.0.1"));
        sent.add(header("Authorization", "Bearer t"));
        answer.set(response(200, List.of(), "{}", sent));
        String expected = "Burp added credentials to the radar request (cookie, Authorization)."
                + " Exclude the radar server from session handling rules.";
        Transport.Altered e = assertThrows(Transport.Altered.class,
                () -> transport.send("GET", JOBS, ownHeaders(), null, Duration.ofSeconds(5)));
        assertEquals(expected, e.getMessage());
        assertThrows(Transport.Altered.class, () -> transport.send("GET", JOBS, ownHeaders(), null, Duration.ofSeconds(5)));
        assertEquals(List.of("Hirdman Radar: " + expected), warnings);
    }

    @Test
    void tokenLikeHeaderNamesCountAsCredentials() {
        for (String name : List.of("X-API-Key", "X-Auth-Token", "X-CSRF-Token", "X-Session-Id", "Proxy-Authorization",
                "X-Client-Secret")) {
            answer.set(response(200, List.of(), "{}", List.of(header("Host", "scan.hirdman.pro"), header(name, "v"))));
            Transport.Altered e = assertThrows(Transport.Altered.class,
                    () -> transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)), name);
            assertTrue(e.getMessage().startsWith("Burp added credentials to the radar request (" + name + ")."),
                    e.getMessage());
        }
    }

    @Test
    void otherAddedHeadersAreLoggedOnceAndTheRequestGoesOn() throws IOException {
        // Bug bounty programmes often ask for a marker header on all traffic; that must not stop the plugin.
        List<HttpHeader> sent = new ArrayList<>(SENT_AS_ASKED);
        sent.add(header("X-HackerOne-Research", "someone"));
        sent.add(header("Accept-Encoding", "gzip"));
        answer.set(response(202, List.of(), "{\"job_id\":\"j1\"}", sent));
        assertEquals(202, transport.send("POST", JOBS, ownHeaders(), "{}", Duration.ofSeconds(30)).status());
        assertEquals(202, transport.send("POST", JOBS, ownHeaders(), "{}", Duration.ofSeconds(30)).status());
        assertEquals(List.of("Hirdman Radar: Burp added headers to the radar request (X-HackerOne-Research,"
                + " Accept-Encoding). They are sent to the radar server too."), warnings);
    }

    @Test
    void http2PseudoHeadersAreNotAdded() throws IOException {
        answer.set(response(200, List.of(), "{}", List.of(header(":authority", "scan.hirdman.pro"), header(":method", "GET"))));
        assertEquals(200, transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)).status());
    }

    @Test
    void theBodyIsReadAsUtf8WhateverBurpThinksOfItsCharset() throws IOException {
        answer.set(response(200, List.of(), "{\"name\":\"Яндекс Почта\"}"));
        assertEquals("{\"name\":\"Яндекс Почта\"}", transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)).body());
    }

    @Test
    void aGzipAnswerIsInflated() throws IOException {
        byte[] zipped = BodyReaderTest.gzip("{\"name\":\"Яндекс Почта\"}".getBytes(StandardCharsets.UTF_8));
        answer.set(response(200, List.of(header("Content-Encoding", "gzip")), zipped, List.of()));
        Reply r = transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5));
        assertEquals("{\"name\":\"Яндекс Почта\"}", r.body());
    }

    @Test
    void aGzipBombIsTooLargeAndAnUnknownEncodingIsUnreadable() throws IOException {
        byte[] bomb = BodyReaderTest.gzip(new byte[Transport.MAX_BODY + 1]);
        answer.set(response(200, List.of(header("content-encoding", "gzip")), bomb, List.of()));
        assertThrows(Transport.TooLarge.class, () -> transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)));
        answer.set(response(200, List.of(header("Content-Encoding", "br")), "x", List.of()));
        assertThrows(Transport.Unreadable.class, () -> transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)));
    }

    @Test
    void anAnswerBurpAlreadyInflatedHasNoEncodingHeaderAndIsPlain() throws IOException {
        answer.set(response(200, List.of(header("Content-Type", "application/json")), "{}"));
        assertEquals("{}", transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)).body());
    }

    @Test
    void theAcceptEncodingTheClientSendsIsNotAnAddedHeader() throws IOException {
        Map<String, String> own = ownHeaders();
        own.put("Accept-Encoding", "gzip");
        List<HttpHeader> sent = new ArrayList<>(SENT_AS_ASKED);
        sent.add(header("Accept-Encoding", "gzip"));
        answer.set(response(200, List.of(), "{}", sent));
        transport.send("GET", JOBS, own, null, Duration.ofSeconds(5));
        assertEquals(List.of(), warnings);
    }

    @Test
    void aRequestDroppedForCredentialsIsAlteredWhateverTheDropLooksLike() {
        // How Burp reports a dropped request (an exception, no response, an empty one) is not known: any of them counts.
        String expected = "Burp added credentials to the radar request (Cookie)."
                + " Exclude the radar server from session handling rules.";
        AtomicReference<Object> result = new AtomicReference<>();
        Http dropping = fake(Http.class, (m, a) -> {
            own.dropped(List.of("Cookie"));
            if (result.get() instanceof RuntimeException e) {
                throw e;
            }
            return result.get();
        });
        BurpTransport t = new BurpTransport(dropping, url -> fake(HttpRequest.class, Map.of("withMethod",
                fake(HttpRequest.class, Map.of()))), d -> options, () -> false, () -> false, warnings::add, own);
        for (Object r : new Object[] {new IllegalStateException("dropped"), null,
                fake(HttpRequestResponse.class, Map.of("response", fake(HttpResponse.class, Map.of("toByteArray",
                        fake(ByteArray.class, Map.of("length", 0)), "statusCode", (short) 0))))}) {
            result.set(r);
            Transport.Altered e = assertThrows(Transport.Altered.class,
                    () -> t.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)));
            assertEquals(expected, e.getMessage());
        }
        assertEquals(List.of("Hirdman Radar: " + expected), warnings, "noted once");
    }

    @Test
    void aFailureWithoutADropIsAnOrdinaryError() {
        answer.set(new IllegalStateException("network down"));
        IOException e = assertThrows(IOException.class, () -> transport.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(1)));
        assertTrue(!(e instanceof Transport.Altered));
        assertEquals(List.of(), warnings);
    }

    @Test
    void aDropElsewhereDoesNotSpoilAnAnswerThatCame() throws IOException {
        Http other = fake(Http.class, (m, a) -> {
            own.dropped(List.of("Cookie"));
            return response(200, List.of(), "{}");
        });
        BurpTransport t = new BurpTransport(other, url -> fake(HttpRequest.class, Map.of("withMethod",
                fake(HttpRequest.class, Map.of()))), d -> options, () -> false, () -> false, warnings::add, own);
        assertEquals(200, t.send("GET", JOBS, Map.of(), null, Duration.ofSeconds(5)).status());
    }
}
