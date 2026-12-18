package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.ResultStore;

class LoginWatchTest {

    final ResultStore store = new ResultStore();
    final LoginWatch watch = new LoginWatch(store);
    final AtomicInteger bodyReads = new AtomicInteger();
    final AtomicInteger regexScans = new AtomicInteger();
    final AtomicInteger mimeReads = new AtomicInteger();
    /** The message length Burp reports, when the test needs it larger than the text. */
    Integer length;
    /** What the headers state; unrecognized unless a test says. */
    MimeType stated = MimeType.UNRECOGNIZED;
    /** The Content-Encoding header Burp reports, and the raw body bytes when the test sends a compressed one. */
    String encoding;
    byte[] rawBody;
    /** Other response headers a test sets. */
    final Map<String, String> headers = new HashMap<>();

    HttpResponseReceived response(String host, String path, int status, String auth, MimeType mime, String body) {
        return response(host, path, status, auth, mime, "HTTP/1.1 " + status + " X\r\n\r\n", body, null);
    }

    HttpResponseReceived response(String host, String path, int status, String auth, MimeType mime, String head, String body,
            String contentLength) {
        String message = head + body;
        HttpService service = fake(HttpService.class, Map.of("host", host));
        HttpRequest request = fake(HttpRequest.class, Map.of("httpService", service, "pathWithoutQuery", path));
        ByteArray bytes = fake(ByteArray.class, (m, a) -> switch (m) {
            case "length" -> length != null ? length : message.length();
            case "indexOf" -> {
                int from = (Integer) a[a.length - 2];
                int to = Math.min((Integer) a[a.length - 1], message.length());
                if (a[0] instanceof Pattern pattern) {
                    regexScans.incrementAndGet();
                    Matcher matcher = pattern.matcher(message).region(from, to);
                    yield matcher.find() ? matcher.start() : -1;
                }
                assertEquals(Boolean.FALSE, a[1], "the word is looked for in any case");
                int at = message.substring(from, to).toLowerCase(Locale.ROOT).indexOf(((String) a[0]).toLowerCase(Locale.ROOT));
                yield at < 0 ? -1 : from + at;
            }
            case "subArray" -> {
                int to = Math.min((Integer) a[1], rawBody.length);
                byte[] part = Arrays.copyOfRange(rawBody, (Integer) a[0], to);
                yield fake(ByteArray.class, Map.of("getBytes", part, "length", part.length));
            }
            default -> Fakes.DEFAULT;
        });
        Map<String, Object> answers = new HashMap<>(Map.of("initiatingRequest", request, "statusCode", (short) status,
                "bodyOffset", head.length()));
        return fake(HttpResponseReceived.class, (m, a) -> switch (m) {
            case "statedMimeType" -> stated;
            case "mimeType" -> {
                mimeReads.incrementAndGet();
                yield mime;
            }
            case "headerValue" -> headers.containsKey((String) a[0]) ? headers.get((String) a[0])
                    : "WWW-Authenticate".equalsIgnoreCase((String) a[0]) ? auth
                    : "Content-Encoding".equalsIgnoreCase((String) a[0]) ? encoding
                    : "Content-Length".equalsIgnoreCase((String) a[0]) ? contentLength : null;
            case "toByteArray" -> {
                bodyReads.incrementAndGet();
                yield bytes;
            }
            case "body" -> throw new AssertionError("body() copies the whole message");
            default -> answers.containsKey(m) ? answers.get(m) : Fakes.DEFAULT;
        });
    }

    LoginPage login(String host) {
        return store.host(host).orElseThrow().login();
    }

    @Test
    void aRedirectToASharedSignInIsNotedWithoutTheProviderAddress() {
        store.found("example.com", List.of("portal.example.com"));
        headers.put("Location", "https://acme.okta.com/app/x/sso/saml?SAMLRequest=abc");
        watch.accept(response("portal.example.com", "/portal/home", 302, null, MimeType.HTML, ""));
        assertEquals(new LoginPage(LoginPage.Kind.FEDERATED, "Okta sign-in", "/portal/"), login("portal.example.com"));
        assertEquals(0, bodyReads.get(), "a redirect needs no body");
        headers.put("Location", "https://okta.com.evil.org/x");
        store.found("example.com", List.of("b.example.com"));
        watch.accept(response("b.example.com", "/", 302, null, MimeType.HTML, ""));
        assertNull(login("b.example.com"));
    }

    @Test
    void jenkinsIsNotedOnItsHeaderAndAPlainLoginIsNot() {
        store.found("example.com", List.of("ci.example.com", "web.example.com"));
        headers.put("X-Jenkins", "2.440.1");
        watch.accept(response("ci.example.com", "/login", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals(new LoginPage(LoginPage.Kind.KNOWN_PATH, "Jenkins", "/login"), login("ci.example.com"));
        headers.clear();
        watch.accept(response("web.example.com", "/login", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals("Password form", login("web.example.com").label());
    }

    @Test
    void onlyHostsTheRadarKnowsAreLookedAt() {
        watch.accept(response("vpn.example.com", "/remote/login", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals(List.of(), store.all());
        assertEquals(0, bodyReads.get());
    }

    @Test
    void notesTheStrongestSignAndStopsReadingBodies() {
        store.found("example.com", List.of("vpn.example.com"));
        watch.accept(response("vpn.example.com", "/", 200, null, MimeType.JSON, "<input type=password>"));
        assertNull(login("vpn.example.com"));
        assertEquals(0, bodyReads.get(), "only HTML bodies are read");
        watch.accept(response("VPN.example.com", "/login", 200, null, MimeType.HTML, "<form><input name=p TYPE = 'Password'>"));
        assertEquals(new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/login"), login("vpn.example.com"));
        watch.accept(response("vpn.example.com", "/other", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals("/login", login("vpn.example.com").path());
        assertEquals(1, bodyReads.get(), "a host with a login page is not read again");
        watch.accept(response("vpn.example.com", "/x", 401, "NTLM", MimeType.HTML, ""));
        assertEquals("NTLM sign-in", login("vpn.example.com").label());
        watch.accept(response("vpn.example.com", "/remote/login", 200, null, MimeType.HTML, ""));
        assertEquals("FortiGate SSL VPN", login("vpn.example.com").label());
    }

    @Test
    void readsOnlyTheStartOfABigBody() {
        store.found("example.com", List.of("a.example.com"));
        String body = "x".repeat(LoginWatch.BODY_LIMIT) + "<input type=password>";
        watch.accept(response("a.example.com", "/", 200, null, MimeType.HTML, body));
        assertNull(login("a.example.com"));
        assertEquals(1, bodyReads.get());
    }

    @Test
    void aPageWithoutTheWordSkipsTheRegex() {
        store.found("example.com", List.of("a.example.com"));
        watch.accept(response("a.example.com", "/", 200, null, MimeType.HTML, "<html>" + "x".repeat(1000) + "</html>"));
        assertNull(login("a.example.com"));
        assertEquals(1, bodyReads.get());
        assertEquals(0, regexScans.get());
    }

    @Test
    void onlyTheBodyIsSearched() {
        store.found("example.com", List.of("a.example.com"));
        watch.accept(response("a.example.com", "/", 200, null, MimeType.HTML, "HTTP/1.1 200 OK\r\nX-Note: type=password\r\n\r\n",
                "<p>hi</p>", null));
        assertNull(login("a.example.com"));
    }

    @Test
    void hugeResponsesAreNotRead() {
        store.found("example.com", List.of("a.example.com"));
        String head = "HTTP/1.1 200 OK\r\n\r\n";
        watch.accept(response("a.example.com", "/", 200, null, MimeType.HTML, head, "<input type=password>",
                String.valueOf(LoginWatch.MAX_BODY + 1)));
        assertNull(login("a.example.com"));
        assertEquals(0, bodyReads.get());
        watch.accept(response("a.example.com", "/", 200, null, MimeType.HTML, head, "<input type=password>", "junk"));
        assertEquals("Password form", login("a.example.com").label());
    }

    @Test
    void aBodyOverTheCapIsNotSearchedEvenWithoutContentLength() {
        // Chunked answers carry no Content-Length; the size Burp holds decides.
        store.found("example.com", List.of("a.example.com"));
        length = (int) LoginWatch.MAX_BODY + 100;
        watch.accept(response("a.example.com", "/", 200, null, MimeType.HTML, "<input type=password>"));
        assertNull(login("a.example.com"));
        assertEquals(0, regexScans.get());
    }

    @Test
    void aHostIsSearchedThirtyTimesWithoutAPasswordFieldAndThenLeftAlone() {
        store.found("example.com", List.of("a.example.com", "b.example.com"));
        for (int i = 0; i < 30; i++) {
            watch.accept(response("a.example.com", "/p" + i, 200, null, MimeType.HTML, "<p>no form</p>"));
        }
        assertEquals(30, bodyReads.get());
        watch.accept(response("a.example.com", "/x", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals(30, bodyReads.get());
        assertNull(login("a.example.com"));
        watch.accept(response("b.example.com", "/x", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals("Password form", login("b.example.com").label());
    }

    @Test
    void aHostOverItsBudgetIsNotAskedForItsMimeType() {
        store.found("example.com", List.of("a.example.com"));
        for (int i = 0; i < LoginWatch.SCANS_PER_HOST; i++) {
            watch.accept(response("a.example.com", "/p" + i, 200, null, MimeType.HTML, "<p>no form</p>"));
        }
        int before = mimeReads.get();
        watch.accept(response("a.example.com", "/y", 200, null, MimeType.HTML, "<p>no form</p>"));
        assertEquals(before, mimeReads.get());
    }

    @Test
    void nonHtmlResponsesDoNotUseTheBudget() {
        store.found("example.com", List.of("a.example.com"));
        for (int i = 0; i < LoginWatch.SCANS_PER_HOST + 5; i++) {
            watch.accept(response("a.example.com", "/s" + i + ".js", 200, null, MimeType.SCRIPT, "x"));
        }
        watch.accept(response("a.example.com", "/login", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals("Password form", login("a.example.com").label());
    }

    @Test
    void aResponseIsReadWhileTheStoreIsLocked() throws Exception {
        store.found("example.com", List.of("a.example.com"));
        java.util.concurrent.ExecutorService other = java.util.concurrent.Executors.newSingleThreadExecutor();
        try {
            synchronized (store) {
                // Nothing to note: the watch only reads and must not wait for the lock.
                other.submit(() -> watch.accept(response("a.example.com", "/", 200, null, MimeType.JSON, "")))
                        .get(2, java.util.concurrent.TimeUnit.SECONDS);
            }
        } finally {
            other.shutdownNow();
        }
    }

    @Test
    void theStatedTypeDecidesFirstAndTheGuessIsAskedOnlyWhenItSaysNothing() {
        store.found("example.com", List.of("a.example.com"));
        for (MimeType t : List.of(MimeType.JSON, MimeType.SCRIPT, MimeType.CSS, MimeType.IMAGE_PNG, MimeType.IMAGE_SVG_XML,
                MimeType.PLAIN_TEXT, MimeType.XML)) {
            stated = t;
            watch.accept(response("a.example.com", "/x", 200, null, MimeType.HTML, "<input type=password>"));
        }
        assertEquals(0, mimeReads.get(), "an explicit type other than HTML never asks mimeType()");
        assertEquals(0, bodyReads.get());
        stated = MimeType.HTML;
        watch.accept(response("a.example.com", "/login", 200, null, MimeType.JSON, "<input type=password>"));
        assertEquals(0, mimeReads.get(), "stated HTML is enough");
        assertEquals("Password form", login("a.example.com").label());
    }

    @Test
    void aPageWithoutAStatedTypeIsStillAskedForItsMimeType() {
        store.found("example.com", List.of("a.example.com", "b.example.com", "c.example.com"));
        stated = MimeType.NONE;
        watch.accept(response("a.example.com", "/login", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals("Password form", login("a.example.com").label());
        stated = MimeType.UNRECOGNIZED;
        watch.accept(response("b.example.com", "/login", 200, null, MimeType.HTML, "<input type=password>"));
        stated = MimeType.AMBIGUOUS;
        watch.accept(response("c.example.com", "/login", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals(3, mimeReads.get());
        assertEquals("Password form", login("c.example.com").label());
    }

    HttpResponseReceived compressed(String host, String encodingHeader, byte[] body) {
        String head = "HTTP/1.1 200 OK\r\n\r\n";
        encoding = encodingHeader;
        // The message is the head plus the raw bytes; subArray serves them.
        rawBody = new byte[head.length() + body.length];
        System.arraycopy(head.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1), 0, rawBody, 0, head.length());
        System.arraycopy(body, 0, rawBody, head.length(), body.length);
        stated = MimeType.HTML;
        length = rawBody.length;
        return response(host, "/login", 200, null, MimeType.HTML, head, "", null);
    }

    @Test
    void aGzipOrDeflatePageIsInflatedToFindThePasswordField() throws Exception {
        store.found("example.com", List.of("a.example.com", "b.example.com"));
        byte[] page = ("<html>" + "x".repeat(2000) + "<input type=password>").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        watch.accept(compressed("a.example.com", "gzip", pro.hirdman.radar.api.BodyReaderTest.gzip(page)));
        assertEquals("Password form", login("a.example.com").label());
        watch.accept(compressed("b.example.com", "Deflate", pro.hirdman.radar.api.BodyReaderTest.deflate(page)));
        assertEquals("Password form", login("b.example.com").label());
    }

    @Test
    void anInflatedPageIsReadOnlyToTheLimit() throws Exception {
        store.found("example.com", List.of("a.example.com"));
        byte[] page = ("x".repeat(LoginWatch.BODY_LIMIT) + "<input type=password>").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        watch.accept(compressed("a.example.com", "gzip", pro.hirdman.radar.api.BodyReaderTest.gzip(page)));
        assertNull(login("a.example.com"));
    }

    @Test
    void aBrotliPageIsSkippedWithoutUsingTheBudget() {
        store.found("example.com", List.of("a.example.com"));
        for (int i = 0; i < LoginWatch.SCANS_PER_HOST + 5; i++) {
            watch.accept(compressed("a.example.com", "br", new byte[] {1, 2, 3}));
        }
        assertEquals(0, bodyReads.get());
        encoding = null;
        length = null;
        watch.accept(response("a.example.com", "/login", 200, null, MimeType.HTML, "<input type=password>"));
        assertEquals("Password form", login("a.example.com").label());
    }

    @Test
    void wantsOnlyResponsesOfHostsWithARowAndNoKnownProductPathYet() {
        store.found("example.com", List.of("a.example.com", "ci.example.com"));
        assertTrue(watch.wants(response("a.example.com", "/", 200, null, MimeType.HTML, "x")));
        assertFalse(watch.wants(response("other.org", "/", 200, null, MimeType.HTML, "x")), "no row");
        store.noteLogin("ci.example.com", new LoginPage(LoginPage.Kind.KNOWN_PATH, "Jenkins", "/login"));
        assertFalse(watch.wants(response("ci.example.com", "/", 200, null, MimeType.HTML, "x")), "nothing better to find");
        store.noteLogin("a.example.com", new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/"));
        assertTrue(watch.wants(response("a.example.com", "/", 200, null, MimeType.HTML, "x")), "a known path may still come");
        assertEquals(0, bodyReads.get(), "wants never reads the body");
    }

    @Test
    void wantsNoResponseThatSaysItIsTooBig() {
        store.found("example.com", List.of("a.example.com"));
        assertFalse(watch.wants(response("a.example.com", "/", 200, null, MimeType.HTML, "HTTP/1.1 200 X\r\n\r\n", "x",
                String.valueOf(LoginWatch.MAX_BODY + 1))));
        assertEquals(0, bodyReads.get());
    }
}
