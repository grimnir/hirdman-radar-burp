package pro.hirdman.radar.api;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Test;

public class BodyReaderTest {

    public static byte[] gzip(byte[] plain) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (OutputStream z = new GZIPOutputStream(out)) {
            z.write(plain);
        }
        return out.toByteArray();
    }

    @Test
    void aBodyWithoutContentEncodingIsReadAsUtf8() throws IOException {
        byte[] bytes = "{\"name\":\"Яндекс Почта\"}".getBytes(StandardCharsets.UTF_8);
        assertEquals("{\"name\":\"Яндекс Почта\"}", BodyReader.read(bytes, null));
        assertEquals("{\"name\":\"Яндекс Почта\"}", BodyReader.read(bytes, ""));
        assertEquals("{\"name\":\"Яндекс Почта\"}", BodyReader.read(bytes, " Identity "));
    }

    @Test
    void aGzipBodyIsInflated() throws IOException {
        byte[] plain = "{\"name\":\"Яндекс Почта\"}".getBytes(StandardCharsets.UTF_8);
        assertEquals("{\"name\":\"Яндекс Почта\"}", BodyReader.read(gzip(plain), "gzip"));
        assertEquals("{\"name\":\"Яндекс Почта\"}", BodyReader.read(gzip(plain), " GZIP "));
    }

    @Test
    void anEmptyBodyStaysEmptyWhateverTheEncoding() throws IOException {
        assertEquals("", BodyReader.read(new byte[0], "gzip"));
    }

    @Test
    void aGzipBodyExactlyAtTheCapIsKept() throws IOException {
        byte[] plain = new byte[Transport.MAX_BODY];
        Arrays.fill(plain, (byte) 'a');
        assertEquals(Transport.MAX_BODY, BodyReader.read(gzip(plain), "gzip").length());
    }

    @Test
    void aBombOverTheCapIsRefusedAsTooLarge() throws IOException {
        // 8 MB and one byte of zeros is a few KB on the wire.
        byte[] bomb = gzip(new byte[Transport.MAX_BODY + 1]);
        assertEquals(true, bomb.length < 100_000);
        assertThrows(Transport.TooLarge.class, () -> BodyReader.read(bomb, "gzip"));
    }

    @Test
    void aTruncatedGzipBodyIsUnreadable() throws IOException {
        byte[] whole = gzip("{\"a\":\"some text that does not compress to nothing 0123456789\"}".getBytes(StandardCharsets.UTF_8));
        byte[] cut = Arrays.copyOf(whole, whole.length - 12);
        assertThrows(Transport.Unreadable.class, () -> BodyReader.read(cut, "gzip"));
    }

    @Test
    void aBodyBurpAlreadyInflatedIsPlainEvenWithTheGzipHeader() throws IOException {
        // No gzip magic bytes: the header is stale, the bytes are the document.
        assertEquals("{}", BodyReader.read("{}".getBytes(StandardCharsets.UTF_8), "gzip"));
        assertEquals("{", BodyReader.read("{".getBytes(StandardCharsets.UTF_8), "gzip"));
    }

    @Test
    void aDamagedGzipBodyWithTheMagicBytesIsStillUnreadable() {
        byte[] damaged = {0x1f, (byte) 0x8b, 8, 0, 1, 2, 3};
        assertThrows(Transport.Unreadable.class, () -> BodyReader.read(damaged, "gzip"));
    }

    @Test
    void aLongEncodingNameIsCutInTheMessage() {
        String long64 = "x".repeat(500);
        Transport.Unreadable e = assertThrows(Transport.Unreadable.class,
                () -> BodyReader.read("{}".getBytes(StandardCharsets.UTF_8), long64));
        assertEquals("answer compressed with " + "x".repeat(64) + ", which was not asked for", e.getMessage());
    }

    @Test
    void anyOtherEncodingIsUnreadable() {
        byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
        for (String encoding : new String[] {"br", "deflate", "zstd", "gzip, br", "compress"}) {
            Transport.Unreadable e = assertThrows(Transport.Unreadable.class, () -> BodyReader.read(body, encoding), encoding);
            assertEquals("answer compressed with " + encoding + ", which was not asked for", e.getMessage());
        }
    }

    @Test
    void theBytesAreNotChangedByTheReader() throws IOException {
        byte[] bytes = {'{', '}'};
        byte[] copy = bytes.clone();
        BodyReader.read(bytes, null);
        assertArrayEquals(copy, bytes);
    }

    public static byte[] deflate(byte[] plain) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (OutputStream z = new java.util.zip.DeflaterOutputStream(out)) {
            z.write(plain);
        }
        return out.toByteArray();
    }

    @Test
    void aPrefixOfAGzipOrDeflateBodyIsInflatedUpToTheLimit() throws IOException {
        byte[] plain = "<input type=password>".repeat(100).getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(plain, BodyReader.inflatePrefix(gzip(plain), "gzip", 1 << 20).orElseThrow());
        assertArrayEquals(plain, BodyReader.inflatePrefix(deflate(plain), " Deflate ", 1 << 20).orElseThrow());
        assertArrayEquals(Arrays.copyOf(plain, 50), BodyReader.inflatePrefix(gzip(plain), "gzip", 50).orElseThrow());
    }

    @Test
    void aBombIsCutAtTheLimitWithoutAnError() throws IOException {
        byte[] bomb = gzip(new byte[Transport.MAX_BODY]);
        assertEquals(1000, BodyReader.inflatePrefix(bomb, "gzip", 1000).orElseThrow().length);
    }

    @Test
    void aCutOffStreamKeepsWhatItGaveAndOtherEncodingsAreNotRead() throws IOException {
        byte[] plain = new byte[100_000];
        new java.util.Random(1).nextBytes(plain);
        byte[] zipped = gzip(plain);
        byte[] cut = Arrays.copyOf(zipped, zipped.length / 2);
        byte[] got = BodyReader.inflatePrefix(cut, "gzip", 1 << 20).orElseThrow();
        assertEquals(true, got.length > 0 && got.length < plain.length);
        assertArrayEquals(Arrays.copyOf(plain, got.length), got);
        assertEquals(java.util.Optional.empty(), BodyReader.inflatePrefix(zipped, "br", 100));
        assertEquals(java.util.Optional.empty(), BodyReader.inflatePrefix(zipped, null, 100));
    }

    @Test
    void aBodyBurpAlreadyInflatedIsReturnedAsItIs() {
        byte[] plain = "<html>".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(plain, BodyReader.inflatePrefix(plain, "gzip", 100).orElseThrow());
        assertArrayEquals(plain, BodyReader.inflatePrefix(plain, "deflate", 100).orElseThrow());
    }

    @Test
    void aRawDeflateBodyWithoutTheZlibHeaderIsInflatedUnderTheSameCap() throws IOException {
        byte[] plain = "<input type=password>".repeat(100).getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        java.util.zip.Deflater d = new java.util.zip.Deflater(java.util.zip.Deflater.DEFAULT_COMPRESSION, true);
        try (OutputStream z = new java.util.zip.DeflaterOutputStream(out, d)) {
            z.write(plain);
        } finally {
            d.end();
        }
        assertArrayEquals(plain, BodyReader.inflatePrefix(out.toByteArray(), "deflate", 1 << 20).orElseThrow());
        assertArrayEquals(Arrays.copyOf(plain, 30), BodyReader.inflatePrefix(out.toByteArray(), "deflate", 30).orElseThrow());
    }
}
