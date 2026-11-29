package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHistoryFilter;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.sitemap.SiteMapFilter;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.LoginPage;

/**
 * Finds the request and response Burp already holds for the login page of a host: the site map first, then the proxy
 * history. One call serves any number of hosts with one site map walk and at most one history walk. Nothing is sent to any
 * host. Walks Burp's stores, so call it off the EDT.
 */
final class LoginLookup {

    private final Function<SiteMapFilter, List<HttpRequestResponse>> siteMap;
    private final Function<ProxyHistoryFilter, List<ProxyHttpRequestResponse>> history;
    private final BiFunction<HttpRequest, HttpResponse, HttpRequestResponse> pair;
    private final BooleanSupplier stopped;

    /** {@code stopped} turns true at unload. */
    LoginLookup(MontoyaApi api, BooleanSupplier stopped) {
        this(api.siteMap()::requestResponses, api.proxy()::history, HttpRequestResponse::httpRequestResponse, stopped);
    }

    /** Burp's factories work only inside Burp, so tests pass their own. */
    LoginLookup(Function<SiteMapFilter, List<HttpRequestResponse>> siteMap,
            Function<ProxyHistoryFilter, List<ProxyHttpRequestResponse>> history,
            BiFunction<HttpRequest, HttpResponse, HttpRequestResponse> pair, BooleanSupplier stopped) {
        this.siteMap = siteMap;
        this.history = history;
        this.pair = pair;
        this.stopped = stopped;
    }

    /** Whether unload has begun: callers add nothing to Burp from then on. */
    boolean stopped() {
        return stopped.getAsBoolean();
    }

    /**
     * The stored item that shows each row's login page, by {@link #key}; rows without a login page or an item are left out.
     * After unload begins it gives none: a walk under way ends at the next item.
     */
    Map<String, HttpRequestResponse> find(Collection<HostResult> rows) {
        Map<String, HostResult> byHost = withLogin(rows);
        if (byHost.isEmpty() || stopped()) {
            return Map.of();
        }
        Map<String, HttpRequestResponse> found = fromSiteMap(byHost);
        if (stopped()) {
            return Map.of();
        }
        if (found.size() < byHost.size()) {
            Map<String, HostResult> rest = new HashMap<>(byHost);
            rest.keySet().removeAll(found.keySet());
            found.putAll(fromHistory(rest));
        }
        return stopped() ? Map.of() : found;
    }

    /** One site map walk: the filter keeps items under each login path, which are then checked for the login page itself. */
    private Map<String, HttpRequestResponse> fromSiteMap(Map<String, HostResult> byHost) {
        List<HttpRequestResponse> items = siteMap.apply(node -> !stopped() && rowAt(node.url(), byHost) != null);
        Map<String, HttpRequestResponse> found = new HashMap<>();
        for (HttpRequestResponse item : items) {
            HostResult row = item.hasResponse() ? rowAt(item.request().url(), byHost) : null;
            if (row != null && shows(item.request(), item.response(), row.login())) {
                String host = key(row);
                // An HTML page beats a script or an image under the same path.
                HttpRequestResponse had = found.get(host);
                if (had == null || (!html(had.response()) && html(item.response()))) {
                    found.put(host, item);
                }
            }
        }
        return found;
    }

    /** One proxy history walk; the newest item that shows the login page wins. */
    // The filter collects the items itself and keeps none, so the returned list is empty.
    @SuppressWarnings("ReturnValueIgnored")
    private Map<String, HttpRequestResponse> fromHistory(Map<String, HostResult> byHost) {
        Map<String, ProxyHttpRequestResponse> newest = new HashMap<>();
        history.apply(p -> {
            if (stopped()) {
                return false;
            }
            HostResult row = p.hasResponse() ? rowAt(p.finalRequest().url(), byHost) : null;
            if (row != null && shows(p.finalRequest(), p.originalResponse(), row.login())) {
                newest.put(key(row), p);
            }
            return false;
        });
        Map<String, HttpRequestResponse> found = new HashMap<>();
        newest.forEach((host, p) -> found.put(host, pair.apply(p.finalRequest(), p.originalResponse())
                .withAnnotations(p.annotations())));
        return found;
    }

    /** The rows that have a login page, by {@link #key}; a later row for the same host wins. */
    static Map<String, HostResult> withLogin(Collection<HostResult> rows) {
        Map<String, HostResult> byHost = new LinkedHashMap<>();
        rows.stream().filter(r -> r.login() != null).forEach(r -> byHost.put(key(r), r));
        return byHost;
    }

    /** The key of a row in the maps of this class. */
    static String key(HostResult row) {
        return row.host().toLowerCase(Locale.ROOT);
    }

    /** Whether the URL is on the row's host, under its login path. Only the URL string is read. */
    static boolean under(@Nullable String url, HostResult row) {
        return rowAt(url, Map.of(key(row), row)) != null;
    }

    /** The row whose host the URL is on, under its login path, or null. Only the URL string is read. */
    static @Nullable HostResult rowAt(@Nullable String url, Map<String, HostResult> byHost) {
        if (url == null) {
            return null;
        }
        int end = BurpSiteMap.authorityEnd(url);
        if (end < 0) {
            return null;
        }
        HostResult row = byHost.get(BurpSiteMap.host(url.substring(0, end).toLowerCase(Locale.ROOT)));
        return row != null && startsWith(url.substring(end), row.login()) ? row : null;
    }

    /** "/owa/" also takes "/owa"; "/" takes every path. Case is ignored, as when the page was noted. */
    private static boolean startsWith(@Nullable String path, @Nullable LoginPage login) {
        if (login == null) {
            return false;
        }
        String prefix = login.path();
        if (prefix.endsWith("/")) {
            prefix = prefix.substring(0, prefix.length() - 1);
        }
        return path != null && path.regionMatches(true, 0, prefix, 0, prefix.length());
    }

    /** The response shows the same login page the plugin noted from traffic. */
    private static boolean shows(@Nullable HttpRequest request, @Nullable HttpResponse response, @Nullable LoginPage login) {
        if (request == null || response == null || login == null) {
            return false;
        }
        return LoginPage.detect(request.pathWithoutQuery(), response.statusCode(), response::headerValue,
                () -> html(response) && LoginWatch.passwordField(response)).filter(login::equals).isPresent();
    }

    private static boolean html(@Nullable HttpResponse response) {
        return response != null && response.mimeType() == MimeType.HTML;
    }
}
