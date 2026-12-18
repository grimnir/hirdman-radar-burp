package pro.hirdman.radar.burp;

import static burp.api.montoya.ui.settings.SettingsPanelSetting.booleanSetting;
import static burp.api.montoya.ui.settings.SettingsPanelSetting.integerSetting;
import static burp.api.montoya.ui.settings.SettingsPanelSetting.listSetting;
import static burp.api.montoya.ui.settings.SettingsPanelSetting.stringSetting;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ui.settings.SettingData;
import burp.api.montoya.ui.settings.SettingsPanelBuilder;
import burp.api.montoya.ui.settings.SettingsPanelPersistence;
import burp.api.montoya.ui.settings.SettingsPanelSetting;
import burp.api.montoya.ui.settings.SettingsPanelWithData;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;
import pro.hirdman.radar.config.Options;
import pro.hirdman.radar.model.Risk;

/**
 * Settings > Extensions > Hirdman Radar, kept in Burp's user settings. Burp takes one panel per extension, so the
 * per-project off switch lives in the plugin tab. Labels double as storage keys: a renamed setting starts from its
 * default for every user, so the names are frozen (RadarSettingsTest). Explanations go into the descriptions.
 */
public final class RadarSettings {

    static final String SERVER_URL = "Server URL";
    static final String VERIFY_TLS = "Verify the server's TLS certificate";
    static final String AUTO_ISSUES = "Create issues automatically";
    static final String OUT_OF_SCOPE = "Include out-of-scope hosts";
    static final String LOWEST = "Lowest severity to report";
    static final String SITE_MAP = "Add discovered subdomains to the site map";
    static final String TRAFFIC = "Check new in-scope hosts seen in traffic";
    static final String HIGHLIGHT = "Highlight hosts with leaks in Proxy history";
    static final String RECHECK = "Re-check hosts that could not be checked";
    static final String ATTEMPTS = "Attempts when the server is unavailable";
    static final String ALWAYS_RESCAN = "Always rescan";
    static final String HARVEST = "Find subdomains in responses";
    /** On, like the login page check beside it, which has no switch: both only read what Burp already has. */
    static final boolean HARVEST_DEFAULT = true;
    static final List<String> LABELS = List.of(SERVER_URL, VERIFY_TLS, AUTO_ISSUES, OUT_OF_SCOPE, LOWEST, SITE_MAP, TRAFFIC, HIGHLIGHT, RECHECK,
            ATTEMPTS, ALWAYS_RESCAN, HARVEST);
    private static final String PANEL_DESCRIPTION = "Only host names you choose leave Burp, to the Server URL below; "
            + "tick Private project in the Hirdman Radar tab to send nothing for a project.";
    private static final String SERVER_URL_INFO = "The server that checks hosts. Only domain and host names are sent, through Burp's "
            + "HTTP stack and its upstream proxy settings, never to the target hosts. No account or API key is used.";
    private static final String VERIFY_TLS_INFO = "Check the server's TLS certificate. Turn this off only behind a proxy that re-signs HTTPS.";
    private static final String AUTO_ISSUES_INFO = "Add issues for the findings of a checked host to Burp's site map. "
            + "Each issue name is created once per host.";
    private static final String OUT_OF_SCOPE_INFO = "Also create issues for hosts outside Burp's scope. "
            + "The scope itself is never changed.";
    private static final String LOWEST_INFO = "Create issues only for findings of this severity or higher.";
    private static final String SITE_MAP_INFO = "Add the subdomains the server finds to the site map as unrequested items. "
            + "Nothing is sent to those hosts.";
    private static final String TRAFFIC_INFO = "Off by default. Send the host names of new in-scope hosts seen in Burp's traffic "
            + "to the server, in batches every 60 seconds; a host checked in the last 24 hours is skipped. "
            + "Requests, responses, cookies and paths stay in Burp.";
    private static final String HIGHLIGHT_INFO = "Mark Proxy history items of hosts with leaks. Local only: the mark comes from "
            + "results already in Burp and nothing is sent.";
    private static final String RECHECK_INFO = "Once, 2 minutes after a job ends, try again the hosts that could not be checked.";
    private static final String ATTEMPTS_INFO = "How many times a request is tried when the server is unavailable, from 1 to 10.";
    private static final String ALWAYS_RESCAN_INFO = "Ask the server for a fresh check instead of its saved result, and on a repeat check "
            + "send the whole domain again, not only its new subdomains and failed checks. "
            + "A domain is still scanned at most once an hour.";
    private static final String HARVEST_INFO = "Look in the headers and the start of text responses Burp already has for new names under "
            + "the domains in the results table, and add them as Not checked yet, marked seen in responses. Nothing is sent, "
            + "no host is contacted; check the rows with the usual button. In Professional it runs as a passive scan check, "
            + "so the responses are the ones Burp's audit tasks in the Dashboard look at.";
    /** How Burp names a panel value in its user settings; Java keeps such keys to 80 characters. */
    static final String STORED_PREFIX = "__managedSettings__";
    private static final List<Risk> LEVELS = List.of(Risk.HIGH, Risk.MEDIUM, Risk.LOW);
    static final List<String> SEVERITIES = LEVELS.stream().map(Risk::label).toList();

    private final SettingsPanelWithData panel;
    private final BooleanSupplier offForProject;
    private final boolean issues;

    /**
     * {@code issues}: Burp has issues (not Community Edition), so the panel shows the issue settings.
     */
    public RadarSettings(MontoyaApi api, BooleanSupplier offForProject, boolean issues) {
        this.offForProject = offForProject;
        this.issues = issues;
        Options d = Options.defaults();
        List<SettingsPanelSetting> settings = new ArrayList<>(List.of(
                stringSetting(SERVER_URL_INFO, SERVER_URL, d.serverUrl()),
                booleanSetting(VERIFY_TLS_INFO, VERIFY_TLS, true)));
        if (issues) {
            settings.addAll(List.of(
                    booleanSetting(AUTO_ISSUES_INFO, AUTO_ISSUES, d.autoIssues()),
                    booleanSetting(OUT_OF_SCOPE_INFO, OUT_OF_SCOPE, d.includeOutOfScope()),
                    listSetting(LOWEST_INFO, LOWEST, SEVERITIES, d.lowest().label())));
        }
        settings.addAll(List.of(
                booleanSetting(SITE_MAP_INFO, SITE_MAP, d.addToSiteMap()),
                booleanSetting(TRAFFIC_INFO, TRAFFIC, d.watchTraffic()),
                booleanSetting(HIGHLIGHT_INFO, HIGHLIGHT, false),
                booleanSetting(RECHECK_INFO, RECHECK, d.recheckNotChecked()),
                integerSetting(ATTEMPTS_INFO, ATTEMPTS, d.attempts()),
                booleanSetting(ALWAYS_RESCAN_INFO, ALWAYS_RESCAN, d.alwaysRescan()),
                booleanSetting(HARVEST_INFO, HARVEST, HARVEST_DEFAULT)));
        panel = SettingsPanelBuilder.settingsPanel()
                .withPersistence(SettingsPanelPersistence.USER_SETTINGS)
                .withTitle("Hirdman Radar")
                .withDescription(PANEL_DESCRIPTION)
                .withKeywords("hirdman", "radar", "leaks", "breach", "infostealer", "subdomain", "credentials")
                .withSettings(settings.toArray(SettingsPanelSetting[]::new))
                .build();
        api.userInterface().registerSettingsPanel(panel);
    }

    /** Current values; cheap, so read before every job. */
    public Options snapshot() {
        return read(panel, offForProject.getAsBoolean(), issues);
    }

    /** Read on the request path (at most once a second), so only this one setting. */
    public boolean watchTraffic() {
        return watchTraffic(panel, offForProject.getAsBoolean());
    }

    /** Read on Proxy responses through a cache. Local only: the colour and note come from the table in memory. */
    public boolean highlightProxy() {
        return highlightProxy(panel);
    }

    /** Read on Burp's response threads through a cache. Local only. */
    public boolean harvestResponses() {
        return harvestResponses(panel);
    }

    public String serverUrl() {
        return serverUrl(panel);
    }

    /** Read on every request to the server. */
    public boolean verifyTls() {
        return verifyTls(panel);
    }

    static boolean watchTraffic(SettingData data, boolean offForProject) {
        return !offForProject && data.getBoolean(TRAFFIC);
    }

    static boolean harvestResponses(SettingData data) {
        return data.getBoolean(HARVEST);
    }

    static boolean highlightProxy(SettingData data) {
        return data.getBoolean(HIGHLIGHT);
    }

    static boolean verifyTls(SettingData data) {
        return data.getBoolean(VERIFY_TLS);
    }

    static String serverUrl(SettingData data) {
        return data.getString(SERVER_URL);
    }

    /** Without issues the panel lacks their settings: no automatic issues, the rest at their defaults. */
    static Options read(SettingData data, boolean offForProject, boolean issues) {
        Options d = Options.defaults();
        return new Options(data.getString(SERVER_URL), issues && data.getBoolean(AUTO_ISSUES),
                issues ? data.getBoolean(OUT_OF_SCOPE) : d.includeOutOfScope(), issues ? severity(data.getString(LOWEST)) : d.lowest(),
                data.getBoolean(SITE_MAP), data.getBoolean(TRAFFIC), data.getBoolean(RECHECK),
                data.getInteger(ATTEMPTS), data.getBoolean(ALWAYS_RESCAN), offForProject);
    }

    private static Risk severity(String label) {
        return LEVELS.stream().filter(r -> r.label().equals(label)).findFirst().orElse(Risk.LOW);
    }
}
