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
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** A login page seen in Burp's traffic on a host. Labels come from a fixed list, so saved data cannot bring in its own text. */
public record LoginPage(Kind kind, String label, String path) {

    /**
     * Weakest first: a known product path says more than a redirect to a shared sign-in, which says more than an HTTP 401,
     * which says more than a password field.
     */
    public enum Kind {
        PASSWORD_FORM, HTTP_AUTH, FEDERATED, KNOWN_PATH
    }

    /** A first path segment kept as it is; anything else, encoded tokens and bidi controls included, becomes "/". */
    private static final Pattern SEGMENT = Pattern.compile("/[A-Za-z0-9._~-]{1,64}(?:/|(?=;)|\\z)");
    static final String PASSWORD_FORM = "Password form";
    /** Jenkins shares /login with others, so the X-Jenkins response header decides, not the path. */
    private static final String JENKINS = "Jenkins";
    private static final String JENKINS_PATH = "/login";
    private static final String ENTRA = "Microsoft Entra ID sign-in";
    private static final String OKTA = "Okta sign-in";
    private static final String GOOGLE = "Google sign-in";
    private static final Set<String> FEDERATED = Set.of(ENTRA, OKTA, GOOGLE);
    /** Lower-case path prefixes of common SSO, VPN and mail sign-in pages; a prefix ending in "/" also matches without it. */
    private static final Map<String, String> PATHS = new LinkedHashMap<>();
    private static final Map<String, String> SCHEMES = Map.of("basic", "HTTP Basic sign-in", "ntlm", "NTLM sign-in",
            "negotiate", "Windows sign-in (Negotiate)", "digest", "HTTP Digest sign-in");
    /** Labels of VPN, single sign-on and remote access pages, which a pentest tries first. */
    private static final Set<String> REMOTE = new HashSet<>();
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
            Map.entry("WordPress login", "wordpress"), Map.entry("CAS sign-in", "cas"), Map.entry("GitLab", "gitlab"),
            Map.entry("Jira", "jira"), Map.entry("Confluence", "confluence"), Map.entry("SonicWall SSL VPN", "sonicwall_vpn"),
            Map.entry("Sophos", "sophos"), Map.entry("Check Point", "checkpoint_vpn"), Map.entry("VMware Horizon", "vmware_horizon"),
            Map.entry("Zimbra", "zimbra"), Map.entry(JENKINS, "jenkins"), Map.entry(ENTRA, "entra_id"), Map.entry(OKTA, "okta"),
            Map.entry(GOOGLE, "google"));
    private static final Map<String, String> BY_CODE = new HashMap<>();

    static {
        remote("/adfs/ls/", "AD FS sign-in");
        remote("/owa/", "Outlook on the web");
        remote("/ecp/", "Exchange admin center");
        remote("/remote/login", "FortiGate SSL VPN");
        remote("/+cscoe+/", "Cisco AnyConnect VPN");
        remote("/dana-na/", "Ivanti Connect Secure VPN");
        remote("/global-protect/", "Palo Alto GlobalProtect VPN");
        remote("/logon/logonpoint/", "Citrix Gateway");
        remote("/vpn/index.html", "Citrix Gateway");
        remote("/my.policy", "F5 BIG-IP APM");
        remote("/auth/realms/", "Keycloak sign-in");
        remote("/rdweb/", "Remote Desktop Web Access");
        other("/wp-login.php", "WordPress login");
        remote("/cas/login", "CAS sign-in");
        other("/users/sign_in", "GitLab");
        other("/login.jsp", "Jira");
        other("/login.action", "Confluence");
        remote("/cgi-bin/welcome", "SonicWall SSL VPN");
        remote("/userportal/", "Sophos");
        remote("/sslvpn/login/", "Check Point");
        remote("/portal/webclient/", "VMware Horizon");
        other("/zimbra/", "Zimbra");
        LABELS.addAll(PATHS.values());
        LABELS.add(JENKINS);
        LABELS.addAll(FEDERATED);
        LABELS.addAll(SCHEMES.values());
        LABELS.add(PASSWORD_FORM);
        CODES.forEach((label, code) -> BY_CODE.put(code, label));
    }

    /** A known path of a VPN, single sign-on or remote access page. */
    private static void remote(String prefix, String label) {
        PATHS.put(prefix, label);
        REMOTE.add(label);
    }

    /** A known path of another product. */
    private static void other(String prefix, String label) {
        PATHS.put(prefix, label);
    }

    /** The labels of {@link #remoteAccess} pages. */
    static Set<String> remoteLabels() {
        return Set.copyOf(REMOTE);
    }

    /** A known path of a VPN, single sign-on or remote access page. */
    public boolean remoteAccess() {
        return kind == Kind.KNOWN_PATH && REMOTE.contains(label);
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
     * The strongest sign in one response, or empty. {@code header} gives a response header by name, null when absent, and
     * is asked only for the headers a rule needs. {@code passwordField} reads the body, so it runs last and only for a
     * 200 that nothing cheaper matched. Only the start of our own path is kept: deeper segments often carry reset or
     * session tokens, and the path ends up in issues and exports. A redirect's target is never kept.
     */
    public static Optional<LoginPage> detect(@Nullable String path, int status, Function<String, @Nullable String> header,
            BooleanSupplier passwordField) {
        String p = path == null || path.isEmpty() ? "/" : path;
        if (status < 400 || status == 401) {
            String prefix = knownPrefix(p);
            if (prefix != null) {
                return Optional.of(new LoginPage(Kind.KNOWN_PATH, Objects.requireNonNull(PATHS.get(prefix)), prefix));
            }
            if (isJenkinsPath(p) && header.apply("X-Jenkins") != null) {
                return Optional.of(new LoginPage(Kind.KNOWN_PATH, JENKINS, JENKINS_PATH));
            }
        }
        if (status == 401) {
            String wwwAuthenticate = header.apply("WWW-Authenticate");
            String label = wwwAuthenticate == null ? null
                    : SCHEMES.get(wwwAuthenticate.strip().split("[\\s,]", 2)[0].toLowerCase(Locale.ROOT));
            if (label != null) {
                return Optional.of(new LoginPage(Kind.HTTP_AUTH, label, firstSegment(p)));
            }
        }
        if (status >= 300 && status < 400) {
            String location = header.apply("Location");
            String label = location == null ? null : federatedLabel(location);
            if (label != null) {
                return Optional.of(new LoginPage(Kind.FEDERATED, label, firstSegment(p)));
            }
        }
        if (status == 200 && passwordField.getAsBoolean()) {
            return Optional.of(new LoginPage(Kind.PASSWORD_FORM, PASSWORD_FORM, firstSegment(p)));
        }
        return Optional.empty();
    }

    /** "/login" and what is under it, ignoring case; not "/loginError". */
    private static boolean isJenkinsPath(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        return lower.equals(JENKINS_PATH) || lower.startsWith(JENKINS_PATH + "/");
    }

    /** The sign-in a redirect target belongs to, by whole host labels, or null. Only http and https targets count. */
    private static @Nullable String federatedLabel(String location) {
        String host = redirectHost(location.strip());
        if (host == null) {
            return null;
        }
        if (host.equals("login.microsoftonline.com")) {
            return ENTRA;
        }
        if (host.equals("accounts.google.com")) {
            return GOOGLE;
        }
        return host.endsWith(".okta.com") ? OKTA : null;
    }

    /** The lower-case host of an absolute or scheme-relative http(s) URL, or null for anything else or any odd character. */
    private static @Nullable String redirectHost(String url) {
        String lower = url.toLowerCase(Locale.ROOT);
        int start = lower.startsWith("https://") ? 8 : lower.startsWith("http://") ? 7 : lower.startsWith("//") ? 2 : -1;
        if (start < 0) {
            return null;
        }
        int end = start;
        while (end < lower.length() && "/\\?#".indexOf(lower.charAt(end)) < 0) {
            end++;
        }
        String authority = lower.substring(start, end);
        // What comes before the last "@" is user info, not the host.
        authority = authority.substring(authority.lastIndexOf('@') + 1);
        int colon = authority.indexOf(':');
        if (colon >= 0) {
            String port = authority.substring(colon + 1);
            if (port.length() > 5 || !port.chars().allMatch(c -> c >= '0' && c <= '9')) {
                return null;
            }
            authority = authority.substring(0, colon);
        }
        String host = authority.endsWith(".") ? authority.substring(0, authority.length() - 1) : authority;
        return !host.isEmpty() && host.chars().allMatch(c -> (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')
                ? host : null;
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
        if (FEDERATED.contains(label)) {
            return restore(Kind.FEDERATED.name(), label, path);
        }
        boolean known = label.equals(PATHS.get(path)) || (JENKINS.equals(label) && JENKINS_PATH.equals(path));
        return known ? restore(Kind.KNOWN_PATH.name(), label, path) : Optional.empty();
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
        String kept = k != Kind.KNOWN_PATH ? firstSegment(path)
                : JENKINS.equals(label) ? JENKINS_PATH : knownPrefix(path);
        return path.equals(kept) ? Optional.of(new LoginPage(k, label, path)) : Optional.empty();
    }
}
