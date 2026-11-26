package pro.hirdman.radar.api;

import java.util.List;
import org.jspecify.annotations.Nullable;

/** GET /api/v1/subdomains: discovered hosts, most important first. */
public record SubdomainList(String domain, List<Subdomain> subdomains, List<String> failedSources) {

    public SubdomainList {
        subdomains = Json.list(subdomains);
        failedSources = Json.list(failedSources);
    }

    /** {@code priority} is 3 (mail, remote access, identity) to 0 (the rest); null from a server that does not send it. */
    public record Subdomain(String host, @Nullable Integer priority) {
    }
}
