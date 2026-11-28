package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import java.util.Objects;
import pro.hirdman.radar.api.ConnectionSettings;
import pro.hirdman.radar.config.Options;

/**
 * The block "Copy diagnostics" puts on the clipboard for a problem report. Versions, the edition, the install source, the
 * setting flags and two counts only: never a domain, host, file path, user name, key or project name, and the Server URL
 * only as default or custom.
 */
public final class Diagnostics {

    /** What the block needs of Burp; plain values, so the text is built without Montoya. */
    public record Burp(String version, long build, String edition, boolean bapp) {
    }

    private Diagnostics() {
    }

    /** Reads Burp's version with its build number, the edition and the install source; not the extension's file path. */
    public static Burp burp(MontoyaApi api) {
        burp.api.montoya.core.Version v = api.burpSuite().version();
        return new Burp(v.toString(), v.buildNumber(), edition(v.edition()), api.extension().isBapp());
    }

    private static String edition(BurpSuiteEdition edition) {
        return switch (edition) {
            case PROFESSIONAL -> "Professional";
            case COMMUNITY_EDITION -> "Community";
            case ENTERPRISE_EDITION -> "Enterprise";
        };
    }

    public static String text(Burp burp, String pluginVersion, Options o, boolean verifyTls, int rows, int jobs) {
        return String.join("\n",
                "Hirdman Radar diagnostics",
                "Plugin: " + pluginVersion,
                "Burp: " + burp.version() + " (build " + burp.build() + "), " + burp.edition(),
                "Installed from: " + (burp.bapp() ? "BApp Store" : "jar"),
                "Java: " + System.getProperty("java.version") + ", " + System.getProperty("os.name") + " "
                        + System.getProperty("os.version"),
                "Server URL: " + (isDefault(o.serverUrl()) ? "default" : "custom"),
                "Verify TLS: " + flag(verifyTls),
                "Create issues automatically: " + flag(o.autoIssues()),
                "Include out-of-scope hosts: " + flag(o.includeOutOfScope()),
                "Lowest severity: " + o.lowest().label(),
                "Add subdomains to the site map: " + flag(o.addToSiteMap()),
                "Check new hosts from traffic: " + flag(o.watchTraffic()),
                "Re-check hosts that could not be checked: " + flag(o.recheckNotChecked()),
                "Attempts: " + o.attempts(),
                "Always rescan: " + flag(o.alwaysRescan()),
                "Private project: " + flag(o.offForProject()),
                "Results: " + rows + " rows, " + jobs + " jobs") + "\n";
    }

    private static String flag(boolean on) {
        return on ? "on" : "off";
    }

    private static boolean isDefault(String serverUrl) {
        try {
            return Objects.equals(ConnectionSettings.of(serverUrl).server(), ConnectionSettings.of(Options.DEFAULT_SERVER).server());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
