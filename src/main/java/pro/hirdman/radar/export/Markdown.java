package pro.hirdman.radar.export;

import java.util.regex.Pattern;
import pro.hirdman.radar.api.Json;

/** Text from the server made safe to paste into a Markdown report: no tags, links, emphasis or table breaks. */
final class Markdown {

    private static final String SPECIAL = "\\`*_{}[]<>()#+!|~@";

    private static final Pattern SCHEME = Pattern.compile("([a-zA-Z][a-zA-Z0-9+.-]*):\\/\\/");
    private static final Pattern WWW = Pattern.compile("(?i)\\b(www)\\.");

    private Markdown() {
    }

    /** One line, with each Markdown mark shown as itself. */
    static String escape(String text) {
        String line = Json.oneLine(text);
        if (line == null) {
            return "";
        }
        StringBuilder b = new StringBuilder(line.length() + 8);
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (SPECIAL.indexOf(c) >= 0) {
                b.append('\\');
            }
            b.append(c);
        }
        // A bare address would still become a link in some report tools: break the scheme and the www.
        String broken = SCHEME.matcher(b).replaceAll("$1:\\\\/\\\\/");
        return WWW.matcher(broken).replaceAll("$1\\\\.");
    }
}
