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
    void notGzipAtAllIsUnreadable() {
        assertThrows(Transport.Unreadable.class, () -> BodyReader.read("{}".getBytes(StandardCharsets.UTF_8), "gzip"));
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
}
