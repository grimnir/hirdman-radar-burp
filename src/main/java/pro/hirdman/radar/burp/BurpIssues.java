package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ScheduledExecutorService;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Supplier;
import pro.hirdman.radar.issues.IssueOptions;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.issues.IssueSpec;
import pro.hirdman.radar.model.HostNames;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;

/**
 * Adds the issues of a checked host to Burp's site map, each name once per host. Rows are handled in batches: one walk of
 * Burp's issues per batch for the hosts this session has not looked at, never under a lock the scan check waits for.
 */
public final class BurpIssues {

    /** Checked rows wait this long for more, so a job's results take one walk of Burp's issues, not one per host. */
    static final Duration GATHER = Duration.ofSeconds(1);

    /** A row to plan; {@code loginOnly} when only its login page is new. */
    private record Ask(HostResult row, boolean loginOnly) {
    }

    /** The issues still missing for a row. */
    private record Missing(HostResult row, List<IssueSpec> specs) {
    }

    private final MontoyaApi api;
    private final Supplier<IssueOptions> options;
    /** Burp's issues under any of the given site map roots, in one walk. */
    private final Function<Set<String>, List<AuditIssue>> existing;
    /** The stored request and response of each login page, by {@link LoginLookup#key}, for the login hosts of a batch. */
    private final Function<List<HostResult>, Map<String, HttpRequestResponse>> evidence;
    /** The issue for a spec, with the requests and responses it shows. */
    private final BiFunction<IssueSpec, List<HttpRequestResponse>, AuditIssue> toIssue;
    private final BiConsumer<Runnable, Duration> later;
    /** Issue keys this session created or found in Burp; a key is claimed before its issue is added. */
    private final Set<String> reported = ConcurrentHashMap.newKeySet();
    /** Base URLs whose issues in Burp were read this session. */
    private final Set<String> looked = ConcurrentHashMap.newKeySet();
    /** Guarded by this: rows waiting for the next batch, the newest row of each host. */
    private final Map<String, Ask> pending = new LinkedHashMap<>();
    private final BooleanSupplier unloading;
    private boolean drainQueued;
    /** Written under this; read without the lock by {@link #stopping}. */
    private volatile boolean closed;
    /** Guarded by this: counts {@link #reportAgain} clears; a walk begun before one does not feed the shared sets. */
    private long generation;
    /**
     * Held while batches and the row menu create issues, so the menu's clear never meets a batch between its claim and
     * Burp's add. The scan check does not take it.
     */
    private final Object createLock = new Object();

    /**
     * Gathered rows wait on the shared {@code timer}, which hands each batch to {@code burpThread}. {@code unloading} turns
     * true at unload: Burp's walks end at the next item and no issue is added after it.
     */
    public BurpIssues(MontoyaApi api, Supplier<IssueOptions> options, Executor burpThread, ScheduledExecutorService timer,
            BooleanSupplier unloading) {
        this(api, options, roots -> existing(api, roots, unloading), new LoginLookup(api, unloading)::find,
                BurpIssues::toIssue, (task, delay) -> SharedTimer.later(timer, () -> burpThread.execute(task), delay), unloading);
    }

    /**
     * Burp's factories work only inside Burp, so tests pass their own. {@code later} runs a task on the Burp thread after a
     * delay.
     */
    BurpIssues(MontoyaApi api, Supplier<IssueOptions> options, Function<Set<String>, List<AuditIssue>> existing,
            Function<List<HostResult>, Map<String, HttpRequestResponse>> evidence,
            BiFunction<IssueSpec, List<HttpRequestResponse>, AuditIssue> toIssue, BiConsumer<Runnable, Duration> later,
            BooleanSupplier unloading) {
        this.api = api;
        this.options = options;
        this.existing = existing;
        this.evidence = evidence;
        this.toIssue = toIssue;
        this.later = later;
        this.unloading = unloading;
    }

    /**
     * Burp's issues under the roots, in one walk: the filter is a predicate on every issue's node, whatever it asks for, so a
     * walk per host would read every issue of the project again. Once {@code stopped}, the filter keeps no more nodes.
     */
    static List<AuditIssue> existing(MontoyaApi api, Set<String> roots, BooleanSupplier stopped) {
        // HashSet: the root of a node without one is null.
        Set<String> wanted = new HashSet<>(roots);
        return api.siteMap().issues(node -> !stopped.getAsBoolean() && wanted.contains(BurpSiteMap.root(node.url())));
    }

    /** Unload has begun or this was closed: nothing more is added to Burp. */
    private boolean stopping() {
        return closed || unloading.getAsBoolean();
    }

    /** A checked row, for the automatic issues: gathered for {@link #GATHER}, then created on the Burp thread. */
    public void offer(HostResult row) {
        gather(new Ask(row, false));
    }

    /** A row whose login page was just noted: only the login page issue is planned for it. */
    public void offerLogin(HostResult row) {
        gather(new Ask(row, true));
    }

    private void gather(Ask ask) {
        synchronized (this) {
            if (closed) {
                return;
            }
            Ask before = pending.get(ask.row().host());
            pending.put(ask.row().host(), before == null || ask.loginOnly() == before.loginOnly() ? ask
                    : new Ask(ask.row(), false));
            if (drainQueued) {
                return;
            }
            drainQueued = true;
        }
        later.accept(this::drain, GATHER);
    }

    /** Extension unload: rows still gathered are dropped. */
    public void close() {
        synchronized (this) {
            closed = true;
            pending.clear();
        }
    }

    private void drain() {
        List<Ask> batch;
        synchronized (this) {
            drainQueued = false;
            batch = new ArrayList<>(pending.values());
            pending.clear();
            if (closed || batch.isEmpty()) {
                return;
            }
        }
        IssueOptions o = options.get();
        if (o.auto()) {
            create(batch, o);
        }
    }

    /** Creates the missing issues of one host; returns how many were added. Never throws: Burp's refusals go to Errors. */
    public int report(HostResult r) {
        return reportAll(List.of(r));
    }

    /** {@link #report} for each row in one batch; returns how many issues were added. */
    public int reportAll(List<HostResult> rows) {
        return create(rows.stream().map(r -> new Ask(r, false)).toList(), options.get());
    }

    /** The row menu's action: goes by what Burp has now, so issues deleted there are created again. */
    public int reportAgain(List<HostResult> rows) {
        synchronized (createLock) {
            synchronized (this) {
                reported.clear();
                looked.clear();
                generation++;
            }
            return reportAll(rows);
        }
    }

    private int create(List<Ask> asks, IssueOptions o) {
        synchronized (createLock) {
            return createNow(asks, o);
        }
    }

    private int createNow(List<Ask> asks, IssueOptions o) {
        int added = 0;
        List<Missing> missing = missing(asks, o);
        Map<String, HttpRequestResponse> pages = loginPages(missing);
        for (Missing m : missing) {
            for (IssueSpec s : m.specs()) {
                // After unload nothing reaches Burp; a walk that was cut short also stops here.
                if (stopping()) {
                    return added;
                }
                // Claimed first: a batch running at the same time skips it.
                if (!reported.add(s.key())) {
                    continue;
                }
                try {
                    api.siteMap().add(toIssue.apply(s, shown(s, m.row(), pages)));
                    added++;
                } catch (RuntimeException e) {
                    // Tried again next time.
                    reported.remove(s.key());
                    api.logging().logToError("Hirdman Radar: issue \"" + s.name() + "\" for " + m.row().host()
                            + " could not be created", e);
                }
            }
        }
        return added;
    }

    /**
     * The stored login pages of every host in the batch whose login issue is about to be created: one lookup for all of
     * them, never one per host. A failed lookup is logged and the issues are created without the page.
     */
    private Map<String, HttpRequestResponse> loginPages(List<Missing> missing) {
        List<HostResult> hosts = missing.stream().filter(m -> m.specs().stream().anyMatch(IssuePlanner::isLogin))
                .map(Missing::row).toList();
        if (hosts.isEmpty()) {
            return Map.of();
        }
        try {
            return evidence.apply(hosts);
        } catch (RuntimeException e) {
            api.logging().logToError("Hirdman Radar: the login pages of " + hosts(hosts.size(), hosts.get(0).host())
                    + " could not be read from Burp, so the issues have no request and response", e);
            return Map.of();
        }
    }

    /** The request and response a spec shows: the stored login page, for the login issue only. */
    private static List<HttpRequestResponse> shown(IssueSpec s, HostResult row, Map<String, HttpRequestResponse> pages) {
        HttpRequestResponse page = IssuePlanner.isLogin(s) ? pages.get(LoginLookup.key(row)) : null;
        return page == null ? List.of() : List.of(page);
    }

    /**
     * The passive scan check's share: the host's issues that neither this session nor Burp has yet. Burp adds what the
     * check returns, so they count as reported and the site map path skips them. The auto option does not apply: a scan
     * is the user's own request. Never throws.
     */
    public List<AuditIssue> forScan(HostResult r) {
        List<Missing> missing = missing(List.of(new Ask(r, false)), options.get());
        if (missing.isEmpty() || stopping()) {
            return List.of();
        }
        List<IssueSpec> specs = missing.get(0).specs();
        List<AuditIssue> issues;
        try {
            issues = specs.stream().map(spec -> toIssue.apply(spec, List.<HttpRequestResponse>of())).toList();
        } catch (RuntimeException e) {
            api.logging().logToError("Hirdman Radar: issues for " + r.host() + " could not be created", e);
            return List.of();
        }
        List<AuditIssue> out = new ArrayList<>();
        for (int i = 0; i < specs.size(); i++) {
            if (reported.add(specs.get(i).key())) {
                out.add(issues.get(i));
            }
        }
        return out;
    }

    /**
     * The issues of checked rows that this session and Burp lack. Hosts not looked at yet are read from Burp in one walk,
     * outside any lock; a failed scope question or walk is logged and gives none for the hosts it concerns.
     */
    private List<Missing> missing(List<Ask> asks, IssueOptions o) {
        List<Missing> planned = new ArrayList<>();
        Set<String> roots = new LinkedHashSet<>();
        for (Ask a : asks) {
            HostResult r = a.row();
            if (r.status() != HostStatus.CHECKED) {
                continue;
            }
            String baseUrl = IssuePlanner.baseUrl(r.host());
            try {
                boolean inScope = api.scope().isInScope(baseUrl);
                List<IssueSpec> specs = a.loginOnly() ? IssuePlanner.planLogin(r, inScope, o, reported)
                        : IssuePlanner.plan(r, inScope, o, reported);
                // Nothing new against what this session knows: no walk, which is the slow part.
                if (!specs.isEmpty()) {
                    planned.add(new Missing(r, specs));
                    if (!looked.contains(baseUrl)) {
                        roots.add(baseUrl);
                    }
                }
            } catch (RuntimeException e) {
                api.logging().logToError("Hirdman Radar: issues for " + r.host() + " could not be created", e);
            }
        }
        Set<String> walked = new HashSet<>();
        if (!roots.isEmpty()) {
            try {
                long before;
                synchronized (this) {
                    before = generation;
                }
                existing.apply(roots).forEach(i -> key(i).ifPresent(walked::add));
                synchronized (this) {
                    // After a clear, what this walk saw holds for this call only: the row menu walks again itself. A walk
                    // cut short by unload saw only part of Burp's issues.
                    if (before == generation && !stopping()) {
                        reported.addAll(walked);
                        looked.addAll(roots);
                    }
                }
            } catch (RuntimeException e) {
                List<Missing> unread = planned.stream().filter(m -> roots.contains(IssuePlanner.baseUrl(m.row().host()))).toList();
                api.logging().logToError("Hirdman Radar: issues for " + hosts(unread) + " could not be created", e);
                // Looked at again next time, so an issue Burp already has is not made twice.
                planned.removeAll(unread);
            }
        }
        return planned.stream().map(m -> new Missing(m.row(), m.specs().stream()
                        .filter(s -> !reported.contains(s.key()) && !walked.contains(s.key())).toList()))
                .filter(m -> !m.specs().isEmpty()).toList();
    }

    private static String hosts(Collection<Missing> rows) {
        return hosts(rows.size(), rows.iterator().next().row().host());
    }

    private static String hosts(int count, String first) {
        return count == 1 ? first : count + " hosts";
    }

    /** The key of an issue already in Burp, by name and host; an address without a host gives none. */
    private static Optional<String> key(AuditIssue i) {
        try {
            String host = URI.create(i.baseUrl()).getHost();
            return HostNames.normalize(host).map(h -> IssueSpec.key(i.name(), IssuePlanner.baseUrl(h)));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    // The server's remediation is generic advice, so it goes under Burp's "Issue remediation", not the per-host field.
    private static AuditIssue toIssue(IssueSpec s, List<HttpRequestResponse> shown) {
        AuditIssueSeverity severity = severity(s);
        return AuditIssue.auditIssue(s.name(), s.detail(), null, s.baseUrl(), severity, confidence(s), s.background(),
                s.remediation(), severity, shown);
    }

    static AuditIssueSeverity severity(IssueSpec s) {
        return AuditIssueSeverity.valueOf(s.severity().toUpperCase(Locale.ROOT));
    }

    static AuditIssueConfidence confidence(IssueSpec s) {
        return AuditIssueConfidence.valueOf(s.confidence().toUpperCase(Locale.ROOT));
    }
}
