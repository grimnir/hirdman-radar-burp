package pro.hirdman.radar.issues;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * Server HTML for issue fields, cut down to bare formatting tags and plain https links to the radar server and the
 * reference sites; everything else is shown as text.
 */
public final class IssueHtml {

    static final int MAX_LENGTH = 10_000;
    /** Deeper tags are text: Swing's HTML views recurse per level and overflow the stack on deep nesting. */
    static final int MAX_DEPTH = 6;
    private static final List<String> TAGS = List.of("p", "b", "i", "ul", "ol", "li");
    // Only the exact form the server writes: https, no attributes but href, no quotes, spaces or & in the address.
    private static final Pattern LINK = Pattern.compile("<a href=\"https://([A-Za-z0-9.-]{1,253})(?:/[A-Za-z0-9._~!$()*+,;=:@%/?#-]{0,300})?\">");
    /** Hosts the server's references point to, each also with "www."; links elsewhere stay out of Burp's reports. */
    private static final Set<String> LINK_HOSTS = Set.of("hirdman.pro", "cwe.mitre.org", "capec.mitre.org", "attack.mitre.org",
            "owasp.org", "cheatsheetseries.owasp.org", "cisa.gov", "pages.nist.gov");
    // Named entities that only stand for text; numeric ones are decoded and go through the raw character rules.
    private static final Pattern ENTITY = Pattern.compile("&(?:(amp|lt|gt|quot|nbsp)|#([0-9]{1,7})|#[xX]([0-9a-fA-F]{1,6}));");

    private IssueHtml() {
    }

    static String clean(@Nullable String html) {
        return clean(html, null);
    }

    /** {@code serverHost}: the radar server, which links may also point to; null for none. */
    static String clean(@Nullable String html, @Nullable String serverHost) {
        if (html == null) {
            return "";
        }
        String s = html.length() > MAX_LENGTH ? html.substring(0, MAX_LENGTH) : html;
        StringBuilder out = new StringBuilder(s.length());
        var entity = ENTITY.matcher(s);
        var link = LINK.matcher(s);
        // Open tags, innermost first: a closer shuts everything inside it, the rest is shut at the end.
        Deque<String> open = new ArrayDeque<>();
        int i = 0;
        while (i < s.length()) {
            int c = s.codePointAt(i);
            if (c == '<') {
                int end = tag(s, i, link, serverHost, open, out);
                if (end > i) {
                    i = end;
                    continue;
                }
            }
            if (c == '&' && entity.region(i, s.length()).lookingAt()) {
                if (entity.group(1) != null) {
                    out.append(entity.group());
                } else if (entity.group(2) != null) {
                    character(Integer.parseInt(entity.group(2)), out);
                } else {
                    character(Integer.parseInt(entity.group(3), 16), out);
                }
                i = entity.end();
                continue;
            }
            character(c, out);
            i += Character.charCount(c);
        }
        while (!open.isEmpty()) {
            out.append("</").append(open.pop()).append('>');
        }
        return out.toString();
    }

    /** One character as text: markup escaped; control, format (bidi), lone surrogate and invalid code points dropped. */
    private static void character(int c, StringBuilder out) {
        switch (c) {
            case '<' -> out.append("&lt;");
            case '>' -> out.append("&gt;");
            case '&' -> out.append("&amp;");
            case '"' -> out.append("&quot;");
            case '\'' -> out.append("&#39;");
            default -> {
                if (!Character.isValidCodePoint(c)
                        || (Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t')) {
                    return;
                }
                int type = Character.getType(c);
                if (type != Character.FORMAT && type != Character.SURROGATE) {
                    out.appendCodePoint(c);
                }
            }
        }
    }

    private static final Pattern TAG = Pattern.compile("<[^>]*>");
    private static final Pattern NUMERIC = Pattern.compile("&#([0-9]{1,7});");

    /**
     * The server's HTML as plain text for a text area: {@link #clean} first, then the tags that are left become line breaks
     * and bullets or go, and the entities become characters. What was escaped stays as the text it was, so the result is
     * never to be shown as HTML.
     */
    public static String plain(@Nullable String html) {
        String s = clean(html)
                .replace("<br>", "\n").replace("</p>", "\n\n").replace("<p>", "").replace("</li>", "\n").replace("<li>", "- ");
        s = TAG.matcher(s).replaceAll("");
        s = NUMERIC.matcher(s).replaceAll(m -> {
            int c = Integer.parseInt(m.group(1));
            return Matcher.quoteReplacement(Character.isValidCodePoint(c) ? new String(Character.toChars(c)) : "");
        });
        s = s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&nbsp;", " ").replace("&amp;", "&");
        return s.replaceAll("\n{3,}", "\n\n").strip();
    }

    /** Plain text for HTML element content (never an attribute): markup characters escaped, entities included. */
    static String text(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    /** Writes the allowed tag at i and returns the index after it; returns i when there is none. */
    private static int tag(String s, int i, Matcher link, @Nullable String serverHost, Deque<String> open,
            StringBuilder out) {
        if (s.startsWith("<br>", i)) {
            out.append("<br>");
            return i + 4;
        }
        if (open.size() < MAX_DEPTH) {
            for (String tag : TAGS) {
                String opener = "<" + tag + ">";
                if (s.startsWith(opener, i)) {
                    out.append(opener);
                    open.push(tag);
                    return i + opener.length();
                }
            }
            if (!open.contains("a") && link.region(i, s.length()).lookingAt() && allowed(link.group(1), serverHost)) {
                out.append(link.group());
                open.push("a");
                return link.end();
            }
        }
        // Only an open tag can be closed.
        Optional<String> closed = open.stream().filter(t -> s.startsWith("</" + t + ">", i)).findFirst();
        if (closed.isPresent()) {
            closeTo(closed.get(), open, out);
            return i + closed.get().length() + 3;
        }
        return i;
    }

    private static boolean allowed(String host, @Nullable String serverHost) {
        String h = host.toLowerCase(Locale.ROOT);
        return h.equalsIgnoreCase(serverHost) || LINK_HOSTS.contains(h.startsWith("www.") ? h.substring(4) : h);
    }

    private static void closeTo(String tag, Deque<String> open, StringBuilder out) {
        String t;
        do {
            t = open.pop();
            out.append("</").append(t).append('>');
        } while (!t.equals(tag));
    }
}
