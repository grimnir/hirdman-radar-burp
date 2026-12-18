package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.MimeType;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.BodyReaderTest;
import pro.hirdman.radar.model.ResultStore;

class HostHarvestTest {

    final ResultStore store = new ResultStore();
    final AtomicBoolean on = new AtomicBoolean(true);
    final HostHarvest harvest = new HostHarvest(store, on::get);
    final AtomicInteger copies = new AtomicInteger();
    final AtomicInteger mimeGuesses = new AtomicInteger();

    HostHarvestTest() {
        store.found("example.com", List.of("www.example.com"));
    }

    HttpResponseReceived response(String head, byte[] body, MimeType stated, String encoding) {
        byte[] headBytes = (head + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        byte[] all = new byte[headBytes.length + body.length];
        System.arraycopy(headBytes, 0, all, 0, headBytes.length);
        System.arraycopy(body, 0, all, headBytes.length, body.length);
        ByteArray message = fake(ByteArray.class, (m, a) -> switch (m) {
            case "length" -> all.length;
            case "subArray" -> {
                copies.incrementAndGet();
                byte[] part = Arrays.copyOfRange(all, (Integer) a[0], Math.min((Integer) a[1], all.length));
                yield fake(ByteArray.class, Map.of("getBytes", part, "length", part.length));
            }
            default -> Fakes.DEFAULT;
        });
        Map<String, Object> answers = new HashMap<>(Map.of("toByteArray", message, "bodyOffset", headBytes.length));
        return fake(HttpResponseReceived.class, (m, a) -> switch (m) {
            case "statedMimeType" -> stated;
            case "mimeType" -> {
                mimeGuesses.incrementAndGet();
                yield MimeType.HTML;
            }
            case "headerValue" -> "Content-Encoding".equalsIgnoreCase((String) a[0]) ? encoding : null;
            default -> answers.containsKey(m) ? answers.get(m) : Fakes.DEFAULT;
        });
    }

    HttpResponseReceived html(String body) {
        return response("HTTP/1.1 200 OK\r\nContent-Type: text/html", body.getBytes(StandardCharsets.UTF_8), MimeType.HTML, null);
    }

    List<String> hosts() {
        return store.domain("example.com").stream().map(r -> r.host()).toList();
    }

    @Test
    void namesUnderATableDomainBecomeFoundRowsSeenInResponses() {
        harvest.accept(html("<a href='https://sso.example.com/x'>x</a> <script src=\"//cdn-int.example.com/a.js\"></script>"
                + " mail: ops@mail.example.com. and jquery.min.js and other.org"));
        assertEquals(List.of("www.example.com", "sso.example.com", "cdn-int.example.com", "mail.example.com"), hosts());
        assertTrue(store.seenInResponses("sso.example.com"));
        assertFalse(store.seenInResponses("www.example.com"));
    }

    @Test
    void headersAreSearchedToo() {
        harvest.accept(response("HTTP/1.1 302 Found\r\nLocation: https://login.example.com/start\r\n"
                + "Content-Security-Policy: default-src 'self' *.example.com api-int.example.com", new byte[0], MimeType.NONE, null));
        assertEquals(List.of("www.example.com", "login.example.com", "api-int.example.com"), hosts());
    }

    @Test
    void theDomainItselfWildcardsInternalNamesAndIpsAreDropped() {
        harvest.accept(html("example.com *.wild.example.com a@example.com 10.0.0.1 host.example.com.evil.org "
                + "x.example.com.internal 192.168.1.example.com"));
        assertEquals(List.of("www.example.com", "192.168.1.example.com"), hosts(),
                "digits are a valid label; only the all-digit last label is an IP");
    }

    @Test
    void theMostSpecificTableDomainTakesTheName() {
        store.found("corp.example.com", List.of("www.corp.example.com"));
        harvest.accept(html("https://a.b.corp.example.com/ https://corp.example.com/ https://z.example.com/"));
        assertEquals(List.of("a.b.corp.example.com"), store.domain("corp.example.com").stream().map(r -> r.host())
                .filter(h -> h.startsWith("a.")).toList());
        assertTrue(hosts().contains("z.example.com"));
        assertFalse(hosts().contains("corp.example.com"), "a domain that is itself in the table is not made a subdomain");
    }

    @Test
    void caseAndPercentAndEscapePrefixesAreHandled() {
        harvest.accept(html("https%3A%2F%2FSSO.Example.COM%2Fx \\u002Fapi.example.com \\x2Fvpn.example.com"));
        assertEquals(List.of("www.example.com", "sso.example.com", "api.example.com", "vpn.example.com"), hosts());
    }

    @Test
    void knownRowsAreNotAddedOrCountedAgain() {
        harvest.accept(html("www.example.com sso.example.com"));
        int copiesBefore = hosts().size();
        harvest.accept(html("www.example.com sso.example.com"));
        assertEquals(copiesBefore, hosts().size());
    }

    @Test
    void atMostFiftyNewNamesPerResponse() {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 80; i++) {
            b.append("h").append(i).append(".example.com ");
        }
        harvest.accept(html(b.toString()));
        assertEquals(1 + 50, hosts().size());
        harvest.accept(html(b.toString()));
        assertEquals(1 + 80, hosts().size(), "the rest comes with the next response");
    }

    @Test
    void atMostTwoThousandNamesPerDomainInASession() {
        ResultStore big = new ResultStore();
        big.found("example.com", List.of("www.example.com"));
        HostHarvest h = new HostHarvest(big, () -> true);
        for (int round = 0; round < 45; round++) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 50; i++) {
                b.append("h").append(round * 50 + i).append(".example.com ");
            }
            h.accept(html(b.toString()));
        }
        assertEquals(1 + HostHarvest.PER_DOMAIN, big.domain("example.com").size());
    }

    @Test
    void offReadsNothing() {
        on.set(false);
        harvest.accept(html("sso.example.com"));
        assertEquals(List.of("www.example.com"), hosts());
        assertEquals(0, copies.get());
    }

    @Test
    void withoutAnyTableDomainNothingIsCopied() {
        HostHarvest empty = new HostHarvest(new ResultStore(), () -> true);
        empty.accept(html("sso.example.com"));
        assertEquals(0, copies.get());
    }

    @Test
    void onlyTextBodiesAreSearchedAndNoMimeGuessIsAsked() {
        byte[] body = "sso.example.com".getBytes(StandardCharsets.UTF_8);
        harvest.accept(response("HTTP/1.1 200 OK", body, MimeType.IMAGE_PNG, null));
        harvest.accept(response("HTTP/1.1 200 OK", body, MimeType.UNRECOGNIZED, null));
        assertEquals(List.of("www.example.com"), hosts());
        harvest.accept(response("HTTP/1.1 200 OK", body, MimeType.SCRIPT, null));
        assertEquals(List.of("www.example.com", "sso.example.com"), hosts());
        assertEquals(0, mimeGuesses.get());
    }

    @Test
    void gzipAndDeflateBodiesAreInflatedAndBrotliIsSkipped() throws Exception {
        byte[] gz = BodyReaderTest.gzip("go to gz.example.com now".getBytes(StandardCharsets.UTF_8));
        byte[] df = BodyReaderTest.deflate("go to df.example.com now".getBytes(StandardCharsets.UTF_8));
        harvest.accept(response("HTTP/1.1 200 OK", gz, MimeType.HTML, "gzip"));
        harvest.accept(response("HTTP/1.1 200 OK", df, MimeType.JSON, "deflate"));
        harvest.accept(response("HTTP/1.1 200 OK", "br.example.com".getBytes(StandardCharsets.UTF_8), MimeType.HTML, "br"));
        assertEquals(List.of("www.example.com", "gz.example.com", "df.example.com"), hosts());
    }

    @Test
    void onlyTheStartOfABigBodyAndNothingOfAHugeOneIsRead() {
        String filler = "x ".repeat(LoginWatch.BODY_LIMIT / 2);
        harvest.accept(html(filler + "late.example.com"));
        assertFalse(hosts().contains("late.example.com"));
        HttpResponseReceived tooBig = fake(HttpResponseReceived.class, (m, a) -> switch (m) {
            case "headerValue" -> "Content-Length".equalsIgnoreCase((String) a[0]) ? String.valueOf(LoginWatch.MAX_BODY + 1) : null;
            case "statedMimeType" -> MimeType.HTML;
            case "toByteArray" -> fake(ByteArray.class, Map.of("length", (int) LoginWatch.MAX_BODY + 100));
            case "bodyOffset" -> 10;
            default -> Fakes.DEFAULT;
        });
        harvest.accept(tooBig);
        assertEquals(List.of("www.example.com"), hosts());
    }

    @Test
    void aTokenOfAnyShapeIsHandledWithoutAnError() {
        List<String> odd = new ArrayList<>(List.of("...", "-.-", ".example.com", "a..example.com", "-a.example.com", "a-.example.com",
                "x".repeat(300) + ".example.com", "y".repeat(64) + ".example.com", "é.example.com"));
        harvest.accept(html(String.join(" ", odd)));
        assertEquals(List.of("www.example.com"), hosts());
    }

    @Test
    void nestedUrlEncodingAndJsonEscapesDoNotLeaveALetterOnTheName() {
        harvest.accept(html("next=https%253A%252F%252Fsso.example.com x=https%25252Fdeep.example.com"));
        harvest.accept(html("{\"a\":\"\\nnl.example.com\\ttab.example.com\\rcr.example.com\"}"));
        harvest.accept(html("\\\\nas.example.com"));
        assertEquals(List.of("www.example.com", "sso.example.com", "deep.example.com", "nl.example.com", "tab.example.com",
                "cr.example.com", "nas.example.com"), hosts());
    }

    @Test
    void theDomainCapIsHardUnderConcurrency() throws Exception {
        ResultStore big = new ResultStore();
        big.found("example.com", List.of("www.example.com"));
        HostHarvest h = new HostHarvest(big, () -> true);
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(8);
        try {
            List<java.util.concurrent.Future<?>> done = new ArrayList<>();
            for (int t = 0; t < 8; t++) {
                int base = t;
                done.add(pool.submit(() -> {
                    for (int round = 0; round < 60; round++) {
                        StringBuilder b = new StringBuilder();
                        for (int i = 0; i < 50; i++) {
                            b.append("h").append(base).append("x").append(round * 50 + i).append(".example.com ");
                        }
                        h.accept(html(b.toString()));
                    }
                }));
            }
            for (java.util.concurrent.Future<?> f : done) {
                f.get(60, java.util.concurrent.TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1 + HostHarvest.PER_DOMAIN, big.domain("example.com").size());
    }

    @Test
    void aTokenWhoseLastLabelIsNoTableDomainsIsNotLookedUp() {
        // The table has only .com domains: a minified script of dotted names costs no lookup of its own.
        assertTrue(store.lastLabels().length == 1 && new String(store.lastLabels()[0], StandardCharsets.UTF_8).equals("com"));
        harvest.accept(html("a.b.c.d.js this.state.value.org x.example.net"));
        assertEquals(List.of("www.example.com"), hosts());
    }

    @Test
    void wantsResponsesOnlyWhenOnWithTableDomainsAndNotTooBig() {
        HttpResponseReceived page = html("x");
        assertTrue(harvest.wants(page));
        on.set(false);
        HostHarvest off = new HostHarvest(store, on::get);
        assertFalse(off.wants(page), "setting off");
        assertFalse(new HostHarvest(new ResultStore(), () -> true).wants(page), "no domains in the table");
        HttpResponseReceived tooBig = fake(HttpResponseReceived.class, (m, a) -> switch (m) {
            case "headerValue" -> "Content-Length".equalsIgnoreCase((String) a[0]) ? String.valueOf(LoginWatch.MAX_BODY + 1) : null;
            default -> Fakes.DEFAULT;
        });
        assertFalse(harvest.wants(tooBig));
        assertEquals(0, copies.get(), "wants never reads the body");
    }

    @Test
    void readsAPlainResponseAsThePassiveCheckHandsIt() {
        harvest.read(html("<a href='https://sso.example.com/x'>x</a>"));
        assertEquals(List.of("www.example.com", "sso.example.com"), hosts());
    }
}
