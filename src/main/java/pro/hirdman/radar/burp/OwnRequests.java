package pro.hirdman.radar.burp;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import pro.hirdman.radar.api.ConnectionSettings;

/**
 * The plugin's own calls to the radar server, seen from Burp's request handler. A call that carries credentials Burp or
 * another extension added is dropped before it leaves; the transport learns of the drop through {@link #drops}, which is
 * safe across threads whatever way Burp reports a dropped request to the sender.
 */
public final class OwnRequests {

    static final String API_PATH = "/api/v1/";

    private final Supplier<String> serverUrl;
    private final AtomicLong drops = new AtomicLong();
    private volatile String lastCredentials = "";

    /** {@code serverUrl}: the Server URL setting as it is now. */
    public OwnRequests(Supplier<String> serverUrl) {
        this.serverUrl = serverUrl;
    }

    /** Whether the request is the plugin's own to the radar server and carries credentials; notes the names when it does. */
    boolean shouldDrop(HttpRequestToBeSent request) {
        if (!request.toolSource().isFromTool(ToolType.EXTENSIONS) || !request.path().startsWith(API_PATH)
                || !toServer(request.httpService())) {
            return false;
        }
        List<String> credentials = CredentialHeaders.classify(request.headers(), CredentialHeaders.BURP_HEADERS).credentials();
        if (credentials.isEmpty()) {
            return false;
        }
        dropped(credentials);
        return true;
    }

    private boolean toServer(HttpService service) {
        URI server;
        try {
            server = ConnectionSettings.of(serverUrl.get()).server();
        } catch (IllegalArgumentException e) {
            return false;
        }
        boolean https = "https".equals(server.getScheme());
        int port = server.getPort() == -1 ? (https ? 443 : 80) : server.getPort();
        String host = service.host();
        return host != null && service.secure() == https && service.port() == port
                && unbracketed(host).toLowerCase(Locale.ROOT).equals(unbracketed(server.getHost()));
    }

    /** A URI keeps the brackets of an IPv6 host; Burp's service host may or may not. */
    private static String unbracketed(String host) {
        return host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
    }

    /** Counts a drop and keeps the header names for the message. */
    void dropped(List<String> credentials) {
        lastCredentials = String.join(", ", credentials);
        drops.incrementAndGet();
    }

    /** How many requests were dropped so far. */
    long drops() {
        return drops.get();
    }

    /** Header names of the latest drop. */
    String lastCredentials() {
        return lastCredentials;
    }
}
