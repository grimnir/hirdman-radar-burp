package pro.hirdman.radar.export;

import java.util.List;
import java.util.function.Function;
import java.util.stream.Collectors;
import pro.hirdman.radar.model.HostResult;

/**
 * The shown rows as lists for the user's own tools (nuclei, httpx, ffuf): the plugin only writes the files and sends
 * nothing to the hosts.
 */
public final class TargetLists {

    public static final String HOSTS_FILE = "hosts.txt";
    public static final String URLS_FILE = "urls.txt";
    public static final String LOGIN_PAGES_FILE = "login-pages.txt";

    private TargetLists() {
    }

    /** One host name per line. */
    public static String hosts(List<HostResult> rows) {
        return lines(rows, HostResult::host);
    }

    /** One https://host/ per line. */
    public static String urls(List<HostResult> rows) {
        return lines(rows, r -> root(r) + "/");
    }

    /** https://host and the path of the login page seen in traffic, for the rows that have one. */
    public static String loginPages(List<HostResult> rows) {
        return lines(rows.stream().filter(r -> r.login() != null).toList(), r -> {
            String path = r.login() == null ? "/" : r.login().path();
            return root(r) + (path.startsWith("/") ? path : "/" + path);
        });
    }

    private static String root(HostResult r) {
        return "https://" + r.host();
    }

    private static String lines(List<HostResult> rows, Function<HostResult, String> line) {
        return rows.stream().map(line).collect(Collectors.joining("\n", "", rows.isEmpty() ? "" : "\n"));
    }
}
