package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.LoginPage.Kind;

class LoginPageTest {

    final AtomicInteger bodyReads = new AtomicInteger();

    Optional<LoginPage> detect(String path, int status, String auth, boolean passwordField) {
        return LoginPage.detect(path, status, name -> name.equals("WWW-Authenticate") ? auth : null, () -> {
            bodyReads.incrementAndGet();
            return passwordField;
        });
    }

    @Test
    void knownPathsNameTheProduct() {
        assertEquals(Optional.of(new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login")),
                detect("/remote/login", 200, null, true));
        assertEquals("Outlook on the web", detect("/OWA/auth/logon.aspx", 302, null, false).orElseThrow().label());
        assertEquals("Outlook on the web", detect("/owa", 401, "NTLM", false).orElseThrow().label());
        assertEquals("Cisco AnyConnect VPN", detect("/+CSCOE+/logon.html", 200, null, false).orElseThrow().label());
        assertEquals(Optional.empty(), detect("/owasp/", 302, null, false));
        assertEquals(Optional.empty(), detect("/remote/login", 404, null, false));
        assertEquals(0, bodyReads.get(), "a known path needs no body");
    }

    @Test
    void http401NamesTheScheme() {
        assertEquals(Optional.of(new LoginPage(Kind.HTTP_AUTH, "NTLM sign-in", "/")), detect("/", 401, "NTLM", false));
        assertEquals("HTTP Basic sign-in", detect("/x", 401, "Basic realm=\"x\"", false).orElseThrow().label());
        assertEquals("Windows sign-in (Negotiate)", detect("/x", 401, "negotiate", false).orElseThrow().label());
        assertEquals("HTTP Digest sign-in", detect("/x", 401, "Digest realm=\"x\", nonce=\"y\"", false).orElseThrow().label());
        assertEquals(Optional.empty(), detect("/api", 401, "Bearer", false));
        assertEquals(Optional.empty(), detect("/x", 403, "Basic", false));
        assertEquals(0, bodyReads.get());
    }

    @Test
    void aPasswordFieldIsTheWeakestSign() {
        assertEquals(Optional.of(new LoginPage(Kind.PASSWORD_FORM, "Password form", "/login")), detect("/login", 200, null, true));
        assertEquals(Optional.empty(), detect("/login", 200, null, false));
        assertEquals(Optional.empty(), detect("/login", 500, null, true));
        assertTrue(new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/").betterThan(
                new LoginPage(Kind.HTTP_AUTH, "NTLM sign-in", "/")));
        assertTrue(new LoginPage(Kind.PASSWORD_FORM, "Password form", "/").betterThan(null));
        assertFalse(new LoginPage(Kind.PASSWORD_FORM, "Password form", "/").betterThan(
                new LoginPage(Kind.PASSWORD_FORM, "Password form", "/x")));
    }

    @Test
    void onlyTheStartOfThePathIsKeptSoTokensStayOut() {
        assertEquals("/owa/", detect("/OWA/auth/logon.aspx", 302, null, false).orElseThrow().path());
        assertEquals("/owa/", detect("/owa", 401, "NTLM", false).orElseThrow().path());
        assertEquals("/cas/login", detect("/cas/login;jsessionid=ABC", 200, null, false).orElseThrow().path());
        assertEquals("/reset/", detect("/reset/MQ/c3k9xq-8f1e/", 200, null, true).orElseThrow().path());
        assertEquals("/login", detect("/login;jsessionid=ABC", 200, null, true).orElseThrow().path());
        assertEquals("/admin/", detect("/admin/x", 401, "Basic", false).orElseThrow().path());
        assertEquals("/", detect("/a\r\nSet-Cookie: x", 401, "Basic", false).orElseThrow().path());
        assertEquals("/", detect("no-slash", 401, "Basic", false).orElseThrow().path());
    }

    @Test
    void aSegmentWithOddCharactersBecomesTheRoot() {
        // The path goes into issues and reports: encoded tokens and bidi controls stay out.
        assertEquals("/", detect("/%41dmin/x", 200, null, true).orElseThrow().path());
        assertEquals("/", detect("/reset\u202E/x", 200, null, true).orElseThrow().path());
        assertEquals("/", detect("/a b", 401, "Basic", false).orElseThrow().path());
        assertEquals("/", detect("/a\n", 401, "Basic", false).orElseThrow().path());
        assertEquals("/My-App_2.0~x/", detect("/My-App_2.0~x/login", 200, null, true).orElseThrow().path());
        assertEquals("/" + "a".repeat(64), detect("/" + "a".repeat(64), 200, null, true).orElseThrow().path());
        assertEquals("/", detect("/" + "a".repeat(65), 200, null, true).orElseThrow().path());
    }

    @Test
    void longPathsAreCut() {
        for (String path : new String[] {"/" + "a".repeat(300), "/" + "a".repeat(300) + "/x", "/" + "a".repeat(199) + "/x"}) {
            String kept = detect(path, 200, null, true).orElseThrow().path();
            assertEquals("/", kept);
            assertTrue(LoginPage.restore("PASSWORD_FORM", "Password form", kept).isPresent(), kept);
        }
    }

    @Test
    void restoreAcceptsOnlyKnownLabelsAndPlainPaths() {
        assertEquals(Optional.of(new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login")),
                LoginPage.restore("KNOWN_PATH", "FortiGate SSL VPN", "/remote/login"));
        assertEquals(Optional.empty(), LoginPage.restore("KNOWN_PATH", "<script>", "/"));
        assertEquals(Optional.empty(), LoginPage.restore("WHATEVER", "Password form", "/"));
        assertEquals(Optional.empty(), LoginPage.restore(null, "Password form", "/"));
        assertEquals(Optional.empty(), LoginPage.restore("PASSWORD_FORM", "Password form", "no-slash"));
        assertEquals(Optional.empty(), LoginPage.restore("PASSWORD_FORM", "Password form", "/a\nb"));
        assertEquals(Optional.empty(), LoginPage.restore("PASSWORD_FORM", "Password form", "/a\n"));
        assertEquals(Optional.empty(), LoginPage.restore("PASSWORD_FORM", "Password form", "/%41dmin/"));
        assertEquals(Optional.empty(), LoginPage.restore("PASSWORD_FORM", "Password form", "/" + "a".repeat(300)));
        assertTrue(LoginPage.restore("PASSWORD_FORM", "Password form", "/reset/").isPresent());
        assertEquals(Optional.empty(), LoginPage.restore("PASSWORD_FORM", "Password form", "/reset/MQ/c3k9xq-8f1e/"));
        assertEquals(Optional.empty(), LoginPage.restore("PASSWORD_FORM", "Password form", "/login;jsessionid=ABC"));
        assertEquals(Optional.empty(), LoginPage.restore("KNOWN_PATH", "Outlook on the web", "/owa/auth/logon.aspx"));
    }

    @Test
    void everyLabelHasItsOwnStableCode() {
        assertEquals("fortigate_vpn", new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login").code());
        assertEquals("password_form", new LoginPage(Kind.PASSWORD_FORM, "Password form", "/").code());
        assertEquals("ntlm", new LoginPage(Kind.HTTP_AUTH, "NTLM sign-in", "/").code());
        assertEquals("citrix_gateway", new LoginPage(Kind.KNOWN_PATH, "Citrix Gateway", "/vpn/index.html").code());
        assertEquals(LoginPage.codes().size(), Set.copyOf(LoginPage.codes().values()).size(), "codes are unique");
        for (java.util.Map.Entry<String, String> e : LoginPage.codes().entrySet()) {
            assertTrue(e.getValue().matches("[a-z][a-z0-9_]*"), e.getValue());
        }
    }

    @Test
    void theRemoteAccessGroupHoldsOnlyRealKnownPathLabels() {
        Set<String> remote = Set.of("AD FS sign-in", "Outlook on the web", "Exchange admin center", "FortiGate SSL VPN",
                "Cisco AnyConnect VPN", "Ivanti Connect Secure VPN", "Palo Alto GlobalProtect VPN", "Citrix Gateway",
                "F5 BIG-IP APM", "Keycloak sign-in", "Remote Desktop Web Access", "CAS sign-in", "SonicWall SSL VPN", "Sophos",
                "Check Point", "VMware Horizon");
        assertEquals(remote, LoginPage.remoteLabels());
        assertTrue(LoginPage.labels().containsAll(LoginPage.remoteLabels()));
        assertTrue(new LoginPage(Kind.KNOWN_PATH, "Citrix Gateway", "/vpn/index.html").remoteAccess());
        assertFalse(new LoginPage(Kind.KNOWN_PATH, "WordPress login", "/wp-login.php").remoteAccess());
        assertFalse(new LoginPage(Kind.HTTP_AUTH, "NTLM sign-in", "/").remoteAccess(), "only a known path is in the group");
    }

    @Test
    void theCodeTableCoversEveryLabelThePluginCanProduce() {
        assertEquals(LoginPage.labels(), LoginPage.codes().keySet());
        assertTrue(LoginPage.knownType("owa", false) && !LoginPage.knownType("owa", true));
        assertTrue(LoginPage.knownType("Outlook on the web", true) && !LoginPage.knownType("Okta sign-in", false));
        assertFalse(LoginPage.knownType(null, false));
    }

    @Test
    void anExportedLoginPageIsReadByCodeOrByLabel() {
        LoginPage fortigate = new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login");
        assertEquals(Optional.of(fortigate), LoginPage.exported("fortigate_vpn", "/remote/login", false));
        assertEquals(Optional.of(fortigate), LoginPage.exported("FortiGate SSL VPN", "/remote/login", true));
        assertEquals(Optional.empty(), LoginPage.exported("FortiGate SSL VPN", "/remote/login", false), "a label is only a 0.2 alias");
        assertEquals(Optional.empty(), LoginPage.exported("fortigate_vpn", "/remote/login", true), "a code is not a 0.2 value");
        assertEquals(Optional.empty(), LoginPage.exported("owa", "/remote/login", false), "the path must belong to the page");
        assertEquals(Optional.of(new LoginPage(Kind.HTTP_AUTH, "HTTP Basic sign-in", "/admin/"))
                , LoginPage.exported("basic", "/admin/", false));
        assertEquals(Optional.empty(), LoginPage.exported("<img>", "/", false));
    }

    /** The product pages of 0.3, with the path prefix a page of the product starts with. */
    static final java.util.Map<String, String[]> PRODUCTS = new java.util.LinkedHashMap<>();

    static {
        PRODUCTS.put("gitlab", new String[] {"GitLab", "/users/sign_in", "/users/sign_in"});
        PRODUCTS.put("jira", new String[] {"Jira", "/login.jsp", "/login.jsp"});
        PRODUCTS.put("confluence", new String[] {"Confluence", "/login.action", "/login.action"});
        PRODUCTS.put("sonicwall_vpn", new String[] {"SonicWall SSL VPN", "/cgi-bin/welcome", "/cgi-bin/welcome/VirtualOffice"});
        PRODUCTS.put("sophos", new String[] {"Sophos", "/userportal/", "/userPortal/webpages/myaccount/login.jsp"});
        PRODUCTS.put("checkpoint_vpn", new String[] {"Check Point", "/sslvpn/login/", "/sslvpn/Login/Login"});
        PRODUCTS.put("vmware_horizon", new String[] {"VMware Horizon", "/portal/webclient/", "/portal/webclient/index.html"});
        PRODUCTS.put("zimbra", new String[] {"Zimbra", "/zimbra/", "/zimbra/"});
    }

    @Test
    void moreProductPagesAreKnownByPath() {
        for (var e : PRODUCTS.entrySet()) {
            String[] p = e.getValue();
            LoginPage page = new LoginPage(Kind.KNOWN_PATH, p[0], p[1]);
            assertEquals(Optional.of(page), detect(p[2], 200, null, false), e.getKey());
            assertEquals(Optional.of(page), detect(p[2].toUpperCase(java.util.Locale.ROOT), 302, null, false), e.getKey());
            assertEquals(e.getKey(), page.code());
            assertEquals(Optional.of(page), LoginPage.restore("KNOWN_PATH", p[0], p[1]), "restore " + e.getKey());
            assertEquals(Optional.of(page), LoginPage.exported(e.getKey(), p[1], false), "exported " + e.getKey());
            assertEquals(Optional.of(page), LoginPage.exported(p[0], p[1], true), "0.2 label " + e.getKey());
            assertEquals(Optional.empty(), LoginPage.exported(e.getKey(), "/other/", false));
        }
        assertEquals(Optional.empty(), detect("/userportalx/", 200, null, false));
        assertEquals(Optional.empty(), detect("/users/sign_in", 404, null, false));
    }

    LoginPage.Kind kindOf(Optional<LoginPage> p) {
        return p.orElseThrow().kind();
    }

    Optional<LoginPage> withHeaders(String path, int status, java.util.Map<String, String> headers) {
        return LoginPage.detect(path, status, headers::get, () -> false);
    }

    @Test
    void jenkinsIsToldApartByItsHeaderNotByThePath() {
        LoginPage jenkins = new LoginPage(Kind.KNOWN_PATH, "Jenkins", "/login");
        assertEquals(Optional.of(jenkins), withHeaders("/login", 200, java.util.Map.of("X-Jenkins", "2.440.1")));
        assertEquals(Optional.of(jenkins), withHeaders("/LOGIN", 200, java.util.Map.of("X-Jenkins", "2.440.1")));
        assertEquals(Optional.empty(), withHeaders("/login", 200, java.util.Map.of()), "a plain /login is not Jenkins");
        assertEquals(Optional.empty(), withHeaders("/login", 200, java.util.Map.of("Server", "Jenkins")));
        assertEquals(Optional.empty(), withHeaders("/loginError", 200, java.util.Map.of("X-Jenkins", "2.440.1")));
        assertEquals(Optional.empty(), withHeaders("/login", 404, java.util.Map.of("X-Jenkins", "2.440.1")));
        assertEquals("jenkins", jenkins.code());
        assertEquals(Optional.of(jenkins), LoginPage.restore("KNOWN_PATH", "Jenkins", "/login"));
        assertEquals(Optional.of(jenkins), LoginPage.exported("jenkins", "/login", false));
        assertEquals(Optional.empty(), LoginPage.exported("jenkins", "/", false));
        assertEquals(Optional.empty(), LoginPage.exported("jenkins", "/login/x", false));
    }

    @Test
    void aPlainLoginPathStaysAPasswordFormWithoutTheJenkinsHeader() {
        assertEquals(Optional.of(new LoginPage(Kind.PASSWORD_FORM, "Password form", "/login")), detect("/login", 200, null, true));
    }

    static final java.util.Map<String, String[]> FEDERATED = java.util.Map.of(
            "entra_id", new String[] {"Microsoft Entra ID sign-in", "https://login.microsoftonline.com/common/oauth2/authorize?x=1"},
            "okta", new String[] {"Okta sign-in", "https://acme.okta.com/app/x/sso/saml"},
            "google", new String[] {"Google sign-in", "https://accounts.google.com/o/saml2/idp?idpid=x"});

    Optional<LoginPage> redirect(String path, int status, String location) {
        return LoginPage.detect(path, status, name -> name.equals("Location") ? location : null, () -> false);
    }

    @Test
    void aRedirectToAKnownProviderIsAFederatedSignIn() {
        for (var e : FEDERATED.entrySet()) {
            LoginPage page = new LoginPage(Kind.FEDERATED, e.getValue()[0], "/portal/");
            assertEquals(Optional.of(page), redirect("/portal/home/x", 302, e.getValue()[1]), e.getKey());
            assertEquals(Optional.of(page), redirect("/portal/home/x", 307, e.getValue()[1].toUpperCase(java.util.Locale.ROOT)), e.getKey());
            assertEquals(e.getKey(), page.code());
            assertEquals(Optional.of(page), LoginPage.restore("FEDERATED", e.getValue()[0], "/portal/"), "restore " + e.getKey());
            assertEquals(Optional.of(page), LoginPage.exported(e.getKey(), "/portal/", false), "exported " + e.getKey());
            assertEquals(Optional.of(page), LoginPage.exported(e.getValue()[0], "/portal/", true));
            assertEquals(Optional.empty(), redirect("/portal/", 200, e.getValue()[1]), "only a redirect");
            assertEquals(Optional.empty(), redirect("/portal/", 404, e.getValue()[1]));
        }
        assertEquals(Optional.of(new LoginPage(Kind.FEDERATED, "Okta sign-in", "/")),
                redirect("/", 302, "//dev-1.okta.com/login"));
        assertEquals("Okta sign-in", redirect("/", 301, "https://a.b.okta.com:443/x").orElseThrow().label());
        assertEquals("Okta sign-in", redirect("/", 302, "HTTPS://ACME.OKTA.COM/x").orElseThrow().label());
        assertEquals("Google sign-in", redirect("/", 302, "https://accounts.google.com").orElseThrow().label());
        assertEquals("Google sign-in", redirect("/", 302, "https://accounts.google.com?x=1").orElseThrow().label());
    }

    @Test
    void lookAlikeProviderHostsAreNotFederated() {
        for (String location : new String[] {"https://okta.com.evil.org/x", "https://acme.okta.com.evil.org/x",
                "https://evil-login.microsoftonline.com.attacker.net/x", "https://evil-login.microsoftonline.com/x",
                "https://login.microsoftonline.com.example.org/x", "https://notaccounts.google.com/x",
                "https://accounts.google.com.example.org/x", "https://okta.com/x", "https://evilokta.com/x",
                "https://x.evilokta.com/x", "https://login.microsoftonline.com@example.org/x",
                "https://example.org/login.microsoftonline.com", "https://example.org/?u=https://acme.okta.com/",
                "https://example.org#@acme.okta.com", "https://example.org\\@acme.okta.com/x", "ftp://acme.okta.com/x",
                "/relative/okta.com", "login.microsoftonline.com", "", "https:///acme.okta.com", "https://acme.okta.com\n.example.org/"}) {
            assertEquals(Optional.empty(), redirect("/", 302, location), location);
        }
        assertEquals(Optional.empty(), redirect("/", 302, null));
        assertEquals("Okta sign-in", redirect("/", 302, "https://user:pw@acme.okta.com/x").orElseThrow().label(),
                "user info is not the host");
    }

    @Test
    void theFederatedPageKeepsOnlyOurOwnPathAndNeverTheProviderAddress() {
        LoginPage page = redirect("/portal/reset/token-123", 302, "https://acme.okta.com/app/x?SAMLRequest=abc").orElseThrow();
        assertEquals("/portal/", page.path());
        assertTrue(page.label().indexOf("acme") < 0 && page.path().indexOf("okta") < 0);
        assertEquals("/", redirect("/%41/x", 302, "https://acme.okta.com/").orElseThrow().path());
    }

    @Test
    void aKnownProductPathBeatsAFederatedRedirectAndRanksAboveAPasswordForm() {
        assertEquals("Outlook on the web", redirect("/owa/", 302, "https://login.microsoftonline.com/x").orElseThrow().label());
        LoginPage federated = new LoginPage(Kind.FEDERATED, "Okta sign-in", "/");
        assertTrue(federated.betterThan(new LoginPage(Kind.HTTP_AUTH, "NTLM sign-in", "/")));
        assertTrue(federated.betterThan(new LoginPage(Kind.PASSWORD_FORM, "Password form", "/")));
        assertTrue(new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/").betterThan(federated));
    }
}
