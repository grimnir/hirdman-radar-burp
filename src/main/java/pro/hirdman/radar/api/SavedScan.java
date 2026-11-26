package pro.hirdman.radar.api;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.Check;

/**
 * GET /api/v1/domain/latest: the last stored scan of a domain, replayed from history without a new check. It is the result
 * document of a domain job; every part is optional for a reader, so a server that sends less still works.
 */
public record SavedScan(@Nullable String domain, @Nullable String status, @Nullable String scannedAt,
        ServerEvent.@Nullable DbStats dbStats, @Nullable Check domainCheck, List<Check> subdomains,
        ServerEvent.@Nullable SubdomainLimit subdomainLimit, ServerEvent.@Nullable Done summary) {

    public SavedScan {
        subdomains = Json.list(subdomains);
    }

    /** When the scan finished, or empty when the server did not say or said something odd. */
    public Optional<Instant> scanned() {
        if (scannedAt == null) {
            return Optional.empty();
        }
        try {
            return Optional.of(OffsetDateTime.parse(scannedAt).toInstant());
        } catch (DateTimeParseException e) {
            return Optional.empty();
        }
    }

    /**
     * The root domain's check and then every subdomain's, as replays: the root is marked as the root, a check without a time
     * of its own gets the time the scan finished.
     */
    public List<Check> checks() {
        List<Check> out = new ArrayList<>();
        if (domainCheck != null) {
            out.add(domainCheck.saved(true, scannedAt));
        }
        for (Check c : subdomains) {
            out.add(c.saved(false, scannedAt));
        }
        return out;
    }
}
