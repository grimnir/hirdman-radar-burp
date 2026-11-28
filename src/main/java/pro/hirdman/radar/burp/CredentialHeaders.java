package pro.hirdman.radar.burp;

import burp.api.montoya.http.message.HttpHeader;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Which headers on a radar request are not the plugin's own. One rule for the check before the send (the request is
 * dropped) and the one after it (the answer is dropped).
 */
final class CredentialHeaders {

    /** Headers Burp itself sets on every request; the rest must be the plugin's own. */
    static final Set<String> BURP_HEADERS = Set.of("host", "content-length", "connection");

    /** Header names that carry a login, a session or a key. */
    private static final Pattern CREDENTIAL =
            Pattern.compile("cookie|authorization|auth|token|session|key|secret|csrf|xsrf|password|jwt|bearer");

    /** Names of the added headers, each once: those that carry credentials, and the others. */
    record Added(List<String> credentials, List<String> other) {
    }

    private CredentialHeaders() {
    }

    /** {@code expected}: lower-case names that need no mention, the plugin's own and Burp's. */
    static Added classify(List<HttpHeader> sent, Set<String> expected) {
        List<String> credentials = new ArrayList<>();
        List<String> other = new ArrayList<>();
        for (HttpHeader h : sent) {
            String name = h.name();
            String lower = name.toLowerCase(Locale.ROOT);
            // HTTP/2 pseudo-headers carry the method, path and host.
            if (name.startsWith(":") || expected.contains(lower) || credentials.contains(name) || other.contains(name)) {
                continue;
            }
            (CREDENTIAL.matcher(lower).find() ? credentials : other).add(name);
        }
        return new Added(credentials, other);
    }
}
