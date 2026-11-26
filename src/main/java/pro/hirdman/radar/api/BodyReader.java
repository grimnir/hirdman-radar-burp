package pro.hirdman.radar.api;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.zip.GZIPInputStream;
import org.jspecify.annotations.Nullable;

/** Turns the body bytes of an answer into text: UTF-8, inflated first when the server compressed it. */
public final class BodyReader {

    private BodyReader() {
    }

    /**
     * {@code contentEncoding} is the answer's header, or null. At most {@link Transport#MAX_BODY} bytes come out of a
     * compressed body, so a small answer cannot grow without bound.
     *
     * @throws Transport.TooLarge when the inflated body is over the cap
     * @throws Transport.Unreadable for an encoding other than gzip or identity, or a damaged gzip body
     */
    public static String read(byte[] body, @Nullable String contentEncoding) throws IOException {
        String named = contentEncoding == null ? "" : contentEncoding.strip();
        String encoding = named.toLowerCase(Locale.ROOT);
        if (encoding.isEmpty() || encoding.equals("identity") || body.length == 0) {
            return new String(body, StandardCharsets.UTF_8);
        }
        if (!encoding.equals("gzip")) {
            throw new Transport.Unreadable("answer compressed with " + named + ", which was not asked for");
        }
        return new String(inflate(body), StandardCharsets.UTF_8);
    }

    private static byte[] inflate(byte[] gzip) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(gzip.length * 8, Transport.MAX_BODY));
        byte[] buffer = new byte[16 * 1024];
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(gzip))) {
            int n;
            while ((n = in.read(buffer)) > 0) {
                if (out.size() + n > Transport.MAX_BODY) {
                    throw new Transport.TooLarge();
                }
                out.write(buffer, 0, n);
            }
        } catch (Transport.TooLarge e) {
            throw e;
        } catch (IOException e) {
            // A cut-off or damaged stream: ZipException, EOFException.
            throw new Transport.Unreadable("answer is not readable gzip: " + e.getMessage());
        }
        return out.toByteArray();
    }
}
