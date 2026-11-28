package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.BiConsumer;
import java.util.function.Function;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.HostResult;

/**
 * Opens the login page of a host in a Repeater tab named "Radar: host". The request is the one Burp already stored, found
 * as for Organizer; without one it is built from the host and the login path. Repeater sends nothing until the user clicks
 * Send, and this class sends nothing either. Walks Burp's stores, so call it off the EDT.
 */
public final class BurpRepeater {

    /** Tabs opened by one action; a longer selection is cut. */
    static final int MAX_TABS = 10;
    /** Missing pages named in the event log line; the rest are counted. */
    private static final int LISTED = 5;

    private final LoginLookup lookup;
    private final Function<String, HttpRequest> fromUrl;
    private final BiConsumer<HttpRequest, String> repeater;

    public BurpRepeater(MontoyaApi api) {
        this(new LoginLookup(api), HttpRequest::httpRequestFromUrl, api.repeater()::sendToRepeater);
    }

    /** Burp's factories work only inside Burp, so tests pass their own. */
    BurpRepeater(LoginLookup lookup, Function<String, HttpRequest> fromUrl, BiConsumer<HttpRequest, String> repeater) {
        this.lookup = lookup;
        this.fromUrl = fromUrl;
        this.repeater = repeater;
    }

    /** Opens a tab for the login page of each row that has one and returns the event log line. */
    public String send(List<HostResult> rows) {
        Map<String, HostResult> byHost = new LinkedHashMap<>();
        rows.stream().filter(r -> r.login() != null).forEach(r -> byHost.put(LoginLookup.key(r), r));
        if (byHost.isEmpty()) {
            return "Hirdman Radar: none of the selected hosts has a login page";
        }
        List<HostResult> chosen = byHost.values().stream().limit(MAX_TABS).toList();
        Map<String, HttpRequestResponse> found = lookup.find(chosen);
        List<String> built = new ArrayList<>();
        for (HostResult row : chosen) {
            HttpRequestResponse item = found.get(LoginLookup.key(row));
            String path = Objects.requireNonNull(row.login()).path();
            if (item == null) {
                built.add(row.host() + path);
            }
            // A request built from the URL is only put into the tab; nothing sends it.
            HttpRequest request = item != null ? item.request() : fromUrl.apply("https://" + row.host() + path);
            repeater.accept(request, "Radar: " + row.host());
        }
        String line = "Hirdman Radar: opened " + StatusText.count(chosen.size(), "login page") + " in Repeater, nothing was sent";
        int cut = byHost.size() - chosen.size();
        if (cut > 0) {
            line += ". " + cut + " more were not opened, send fewer at a time";
        }
        if (!built.isEmpty()) {
            String listed = String.join(", ", built.subList(0, Math.min(LISTED, built.size())));
            line += ". Burp had no stored request for " + listed + (built.size() > LISTED ? " and " + (built.size() - LISTED) + " more" : "")
                    + ", so Repeater has " + (built.size() == 1 ? "a new one" : "new ones");
        }
        return line;
    }
}
