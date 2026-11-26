package pro.hirdman.radar.model;

import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** A login page seen in Burp's traffic on a host. Labels come from a fixed list, so saved data cannot bring in its own text. */
public record LoginPage(Kind kind, String label, String path) {

    /** Weakest first: a known product path says more than an HTTP 401, which says more than a password field. */
    public enum Kind {
        PASSWORD_FORM, HTTP_AUTH, KNOWN_PATH
    }

    /** A first path segment kept as it is; anything else, encoded tokens and bidi controls included, becomes "/". */
    private static final Pattern SEGMENT = Pattern.compile("/[A-Za-z0-9._~-]{1,64}(?:/|(?=;)|\\z)");
    static final String PASSWORD_FORM = "Password form";
    /** Lower-case path prefixes of common SSO, VPN and mail sign-in pages; a prefix ending in "/" also matches without it. */
    private static final Map<String, String> PATHS = new LinkedHashMap<>();
    private static final Map<String, String> SCHEMES = Map.of("basic", "HTTP Basic sign-in", "ntlm", "NTLM sign-in",
            "negotiate", "Windows sign-in (Negotiate)", "digest", "HTTP Digest sign-in");
    private static final Set<String> LABELS = new HashSet<>();
    /** The stable name of each label in the JSON export, so a label can be reworded without breaking files. */
    private static final Map<String, String> CODES = Map.ofEntries(Map.entry(PASSWORD_FORM, "password_form"),
            Map.entry("HTTP Basic sign-in", "basic"), Map.entry("NTLM sign-in", "ntlm"),
            Map.entry("Windows sign-in (Negotiate)", "negotiate"), Map.entry("HTTP Digest sign-in", "digest"),
            Map.entry("AD FS sign-in", "adfs"), Map.entry("Outlook on the web", "owa"), Map.entry("Exchange admin center", "ecp"),
            Map.entry("FortiGate SSL VPN", "fortigate_vpn"), Map.entry("Cisco AnyConnect VPN", "cisco_anyconnect"),
            Map.entry("Ivanti Connect Secure VPN", "ivanti_vpn"), Map.entry("Palo Alto GlobalProtect VPN", "globalprotect"),
            Map.entry("Citrix Gateway", "citrix_gateway"), Map.entry("F5 BIG-IP APM", "f5_apm"),
            Map.entry("Keycloak sign-in", "keycloak"), Map.entry("Remote Desktop Web Access", "rdweb"),
            Map.entry("WordPress login", "wordpress"), Map.entry("CAS sign-in", "cas"));
    private static final Map<String, String> BY_CODE = new HashMap<>();

    static {
        PATHS.put("/adfs/ls/", "AD FS sign-in");
        PATHS.put("/owa/", "Outlook on the web");
        PATHS.put("/ecp/", "Exchange admin center");
        PATHS.put("/remote/login", "FortiGate SSL VPN");
        PATHS.put("/+cscoe+/", "Cisco AnyConnect VPN");
        PATHS.put("/dana-na/", "Ivanti Connect Secure VPN");
        PATHS.put("/global-protect/", "Palo Alto GlobalProtect VPN");
        PATHS.put("/logon/logonpoint/", "Citrix Gateway");
        PATHS.put("/vpn/index.html", "Citrix Gateway");
        PATHS.put("/my.policy", "F5 BIG-IP APM");
        PATHS.put("/auth/realms/", "Keycloak sign-in");
        PATHS.put("/rdweb/", "Remote Desktop Web Access");
        PATHS.put("/wp-login.php", "WordPress login");
        PATHS.put("/cas/login", "CAS sign-in");
        LABELS.addAll(PATHS.values());
        LABELS.addAll(SCHEMES.values());
        LABELS.add(PASSWORD_FORM);
        CODES.forEach((label, code) -> BY_CODE.put(code, label));
    }

    /** Label to code, for every label the plugin can write. */
    public static Map<String, String> codes() {
        return CODES;
    }

    /** Every label the plugin can produce. */
    static Set<String> labels() {
        return LABELS;
    }

    /** Whether {@code type} names a login page the plugin writes: a code, or a label when {@code legacy}. */
    public static boolean knownType(@Nullable String type, boolean legacy) {
        return type != null && (legacy ? LABELS.contains(type) : BY_CODE.containsKey(type));
    }

    /** The stable name of this page's label in the JSON export. */
    public String code() {
        return Objects.requireNonNull(CODES.get(label), label);
    }

    public boolean betterThan(@Nullable LoginPage other) {
        return other == null || kind.compareTo(other.kind) > 0;
    }

    /**
     * The strongest sign in one response, or empty. {@code passwordField} reads the body, so it runs last and only for a
     * 200 that nothing cheaper matched. Only the start of the path is kept: deeper segments often carry reset or session
     * tokens, and the path ends up in issues and exports.
     */
    public static Optional<LoginPage> detect(@Nullable String path, int status, @Nullable String wwwAuthenticate,
            BooleanSupplier passwordField) {
        String p = path == null || path.isEmpty() ? "/" : path;
        if (status < 400 || status == 401) {
            String prefix = knownPrefix(p);
            if (prefix != null) {
                return Optional.of(new LoginPage(Kind.KNOWN_PATH, Objects.requireNonNull(PATHS.get(prefix)), prefix));
            }
        }
        if (status == 401 && wwwAuthenticate != null) {
            String label = SCHEMES.get(wwwAuthenticate.strip().split("[\\s,]", 2)[0].toLowerCase(Locale.ROOT));
            if (label != null) {
                return Optional.of(new LoginPage(Kind.HTTP_AUTH, label, firstSegment(p)));
            }
        }
        if (status == 200 && passwordField.getAsBoolean()) {
            return Optional.of(new LoginPage(Kind.PASSWORD_FORM, PASSWORD_FORM, firstSegment(p)));
        }
        return Optional.empty();
    }

    /** The listed prefix the path starts with, ignoring case, or null. */
    private static @Nullable String knownPrefix(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        for (String prefix : PATHS.keySet()) {
            if (lower.startsWith(prefix)
                    || (prefix.endsWith("/") && lower.equals(prefix.substring(0, prefix.length() - 1)))) {
                return prefix;
            }
        }
        return null;
    }

    /** "/admin/" for "/admin/reset/token", "/login" for "/login;jsessionid=x", "/" for anything else. */
    private static String firstSegment(String path) {
        Matcher m = SEGMENT.matcher(path);
        return m.lookingAt() ? m.group() : "/";
    }

    /**
     * A login page as the JSON export writes it, by code and path; {@code legacy} reads a label instead, as 0.2 wrote it.
     * Empty when it is not one the plugin itself writes.
     */
    public static Optional<LoginPage> exported(@Nullable String type, @Nullable String path, boolean legacy) {
        String label = type == null ? null : legacy ? type : BY_CODE.get(type);
        if (label == null) {
            return Optional.empty();
        }
        if (PASSWORD_FORM.equals(label)) {
            return restore(Kind.PASSWORD_FORM.name(), label, path);
        }
        if (SCHEMES.containsValue(label)) {
            return restore(Kind.HTTP_AUTH.name(), label, path);
        }
        return label.equals(PATHS.get(path)) ? restore(Kind.KNOWN_PATH.name(), label, path) : Optional.empty();
    }

    /** A saved login page, or empty when anything in it is not what the plugin itself writes. */
    public static Optional<LoginPage> restore(@Nullable String kind, @Nullable String label, @Nullable String path) {
        if (kind == null || label == null || path == null) {
            return Optional.empty();
        }
        Kind k;
        try {
            k = Kind.valueOf(kind);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        if (!LABELS.contains(label)) {
            return Optional.empty();
        }
        String kept = k == Kind.KNOWN_PATH ? knownPrefix(path) : firstSegment(path);
        return path.equals(kept) ? Optional.of(new LoginPage(k, label, path)) : Optional.empty();
    }
}
