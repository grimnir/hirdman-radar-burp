package pro.hirdman.radar.burp;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * Professional: the subdomain search runs as a passive check, once per request, so Burp's scanner schedules and throttles
 * it. It reports no issue: new names go to the results table. Nothing is sent anywhere.
 */
public final class HarvestScanCheck implements PassiveScanCheck {

    static final String NAME = "Hirdman Radar: subdomains in responses";

    private final Consumer<HttpResponse> harvest;
    private final Function<List<AuditIssue>, AuditResult> result;
    private final BiConsumer<String, Throwable> error;
    private final AtomicBoolean logged = new AtomicBoolean();

    /** {@code harvest} is {@link HostHarvest#read}. */
    public HarvestScanCheck(Consumer<HttpResponse> harvest, BiConsumer<String, Throwable> error) {
        this(harvest, AuditResult::auditResult, error);
    }

    /** Burp's factories work only inside Burp, so tests pass their own. */
    HarvestScanCheck(Consumer<HttpResponse> harvest, Function<List<AuditIssue>, AuditResult> result,
            BiConsumer<String, Throwable> error) {
        this.harvest = harvest;
        this.result = result;
        this.error = error;
    }

    @Override
    public String checkName() {
        return NAME;
    }

    @Override
    public AuditResult doCheck(HttpRequestResponse base) {
        try {
            if (base.hasResponse()) {
                harvest.accept(base.response());
            }
        } catch (RuntimeException e) {
            if (!logged.getAndSet(true)) {
                error.accept("Hirdman Radar: the subdomain search skipped a response", e);
            }
        }
        return result.apply(List.of());
    }

    /** It reports no issue, so Burp never asks; any two are kept. */
    @Override
    public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue added) {
        return ConsolidationAction.KEEP_BOTH;
    }
}
