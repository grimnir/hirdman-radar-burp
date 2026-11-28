package pro.hirdman.radar.api;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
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
            throw new Transport.Unreadable("answer compressed with " + (named.length() > 64 ? named.substring(0, 64) : named) + ", which was not asked for");
        }
        if (body.length < 2 || body[0] != 0x1f || body[1] != (byte) 0x8b) {
            // Burp may have inflated the answer and kept the header; a damaged real gzip still has the magic bytes.
            return new String(body, StandardCharsets.UTF_8);
        }
        return new String(inflate(body), StandardCharsets.UTF_8);
    }

    /**
     * The first {@code limit} bytes of a gzip or deflate body inflated, for a reader that wants only the start of a page.
     * Never throws for size or damage: a cut-off or broken stream gives what it had produced. A body that does not look
     * compressed (Burp may have inflated it and kept the header) comes back as it is. Empty for any other encoding.
     */
    public static Optional<byte[]> inflatePrefix(byte[] body, @Nullable String contentEncoding, int limit) {
        String encoding = contentEncoding == null ? "" : contentEncoding.strip().toLowerCase(Locale.ROOT);
        boolean gzip = encoding.equals("gzip") || encoding.equals("x-gzip");
        if (!gzip && !encoding.equals("deflate")) {
            return Optional.empty();
        }
        if (gzip && !isGzip(body)) {
            return Optional.of(body);
        }
        // Some servers send deflate without the zlib header; text that is not deflate at all gives nothing and stays as it is.
        boolean raw = !gzip && !isZlib(body);
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(limit, Math.max(16, body.length * 4)));
        Inflater inflater = gzip ? null : new Inflater(raw);
        try (InputStream in = gzip ? new GZIPInputStream(new ByteArrayInputStream(body))
                : new InflaterInputStream(new ByteArrayInputStream(body), inflater)) {
            drain(in, out, limit, false);
        } catch (IOException e) {
            // A cut-off or damaged stream: what came out so far is kept.
        } finally {
            if (inflater != null) {
                inflater.end();
            }
        }
        return Optional.of(raw && out.size() == 0 ? body : out.toByteArray());
    }

    private static boolean isGzip(byte[] b) {
        return b.length >= 2 && b[0] == 0x1f && b[1] == (byte) 0x8b;
    }

    /** The two-byte zlib header: deflate method, and a check value that makes it divisible by 31. */
    private static boolean isZlib(byte[] b) {
        return b.length >= 2 && (b[0] & 0x0f) == 8 && (((b[0] & 0xff) << 8) | (b[1] & 0xff)) % 31 == 0;
    }

    private static byte[] inflate(byte[] gzip) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(gzip.length * 4, 1 << 20));
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(gzip))) {
            drain(in, out, Transport.MAX_BODY, true);
        } catch (Transport.TooLarge e) {
            throw e;
        } catch (IOException e) {
            // A cut-off or damaged stream: ZipException, EOFException.
            throw new Transport.Unreadable("answer is not readable gzip: " + e.getMessage());
        }
        return out.toByteArray();
    }

    /** Copies at most {@code limit} bytes; past it, {@code strict} throws TooLarge and otherwise the copy just stops. */
    private static void drain(InputStream in, ByteArrayOutputStream out, int limit, boolean strict) throws IOException {
        byte[] buffer = new byte[16 * 1024];
        int n;
        while ((n = in.read(buffer)) > 0) {
            if (out.size() + n > limit) {
                if (strict) {
                    throw new Transport.TooLarge();
                }
                out.write(buffer, 0, limit - out.size());
                return;
            }
            out.write(buffer, 0, n);
        }
    }
}
