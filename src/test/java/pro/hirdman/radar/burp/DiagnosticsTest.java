package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.BurpSuite;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Version;
import burp.api.montoya.extension.Extension;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.config.Options;
import pro.hirdman.radar.model.Risk;

class DiagnosticsTest {

    static final String SECRET_FILE = "/Users/jdoe/Burp/extensions/hirdman-radar-secret.jar";

    static MontoyaApi api(BurpSuiteEdition edition, boolean bapp) {
        Version version = fake(Version.class, (m, a) -> switch (m) {
            case "toString" -> "2026.7.1";
            case "buildNumber" -> 123456L;
            case "edition" -> edition;
            // The deprecated parts and the name are not read.
            default -> throw new AssertionError("Version." + m);
        });
        Extension extension = fake(Extension.class, (m, a) -> switch (m) {
            case "isBapp" -> bapp;
            case "filename" -> throw new AssertionError("the extension's file path must not be read: " + SECRET_FILE);
            default -> Fakes.DEFAULT;
        });
        return fake(MontoyaApi.class, Map.of("burpSuite", fake(BurpSuite.class, Map.of("version", version)), "extension", extension));
    }

    static Options options(String url) {
        return new Options(url, true, false, Risk.HIGH, false, true, true, 3, true, false);
    }

    @Test
    void burpIsReadFromMontoyaWithoutTheFilePath() {
        assertEquals(new Diagnostics.Burp("2026.7.1", 123456L, "Professional", true),
                Diagnostics.burp(api(BurpSuiteEdition.PROFESSIONAL, true)));
        assertEquals(new Diagnostics.Burp("2026.7.1", 123456L, "Community", false),
                Diagnostics.burp(api(BurpSuiteEdition.COMMUNITY_EDITION, false)));
        assertEquals("Enterprise", Diagnostics.burp(api(BurpSuiteEdition.ENTERPRISE_EDITION, false)).edition());
    }

    @Test
    void theBlockNamesTheVersionsTheInstallSourceTheSettingsAndTheCounts() {
        String text = Diagnostics.text(new Diagnostics.Burp("2026.7.1", 123456L, "Professional", true), "0.3.0",
                options(Options.DEFAULT_SERVER), true, 120, 3);
        assertTrue(text.contains("Plugin: 0.3.0"), text);
        assertTrue(text.contains("Burp: 2026.7.1 (build 123456), Professional"), text);
        assertTrue(text.contains("Installed from: BApp Store"), text);
        assertTrue(text.contains("Java: " + System.getProperty("java.version")), text);
        assertTrue(text.contains(System.getProperty("os.name") + " " + System.getProperty("os.version")), text);
        assertTrue(text.contains("Server URL: default"), text);
        assertTrue(text.contains("Verify TLS: on"), text);
        assertTrue(text.contains("Create issues automatically: on"), text);
        assertTrue(text.contains("Include out-of-scope hosts: off"), text);
        assertTrue(text.contains("Lowest severity: High"), text);
        assertTrue(text.contains("Check new hosts from traffic: on"), text);
        assertTrue(text.contains("Attempts: 3"), text);
        assertTrue(text.contains("Always rescan: on"), text);
        assertTrue(text.contains("Private project: off"), text);
        assertTrue(text.contains("Results: 120 rows, 3 jobs"), text);
        assertTrue(Diagnostics.text(new Diagnostics.Burp("1", 1, "Community", false), "0.3.0", options(Options.DEFAULT_SERVER), false, 1, 1)
                .contains("Installed from: jar"));
    }

    @Test
    void aServerOtherThanTheDefaultIsOnlyCalledCustom() {
        for (String url : List.of("https://radar.internal.example:8443/api", "http://bad", "not a url", "")) {
            String text = Diagnostics.text(new Diagnostics.Burp("1", 1, "Pro", false), "0.3.0", options(url), true, 0, 0);
            assertTrue(text.contains("Server URL: custom"), text);
        }
        assertTrue(Diagnostics.text(new Diagnostics.Burp("1", 1, "Pro", false), "0.3.0", options("https://scan.hirdman.pro/"), true, 0, 0)
                .contains("Server URL: default"));
    }

    @Test
    void theBlockHoldsNoDomainsHostsPathsUsersOrKeys() {
        String url = "https://secret-radar.client-internal.example:8443/api/v1?key=KEY-123456";
        String text = Diagnostics.text(new Diagnostics.Burp("2026.7.1", 1, "Professional", false), "0.3.0", options(url), true, 5, 2);
        List<String> sensitive = List.of(url, "secret-radar", "client-internal", "8443", "KEY-123456", "example.com", SECRET_FILE,
                "hirdman-radar-secret", "/Users/jdoe", "jdoe", "http", "://");
        for (String value : sensitive) {
            assertFalse(text.contains(value), value + " in " + text);
        }
        // This machine's own user and paths, unless the name is too short to tell from other words.
        for (String key : List.of("user.name", "user.home", "java.home", "user.dir")) {
            String own = System.getProperty(key);
            assertTrue(own == null || own.length() < 4 || !text.contains(own), key + " in " + text);
        }
        assertTrue(text.contains("Server URL: custom"));
    }
}
