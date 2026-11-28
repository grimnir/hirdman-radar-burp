package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.issues.IssueSpec;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;

/**
 * How many issues of Medium severity or higher Burp holds for each host, other than the plugin's own. Professional only.
 * A shown domain is read once: one walk of Burp's issues for the roots of all its hosts not read yet, on the Burp thread,
 * a few seconds after it is shown. New issues come through the scanner's issue handler. Nothing is stored or exported;
 * a count is one per issue name and base URL, so a re-reported issue is not counted twice.
 */
public final class BurpFindings {

    /** A domain shown on screen waits this long, so switching through the chooser does not walk every domain passed. */
    static final Duration SHOW_DELAY = Duration.ofSeconds(2);
    /** Hosts found after a domain was read wait this long, so a scan that adds hosts does not walk Burp's issues again and again. */
    static final Duration REWALK_DELAY = Duration.ofSeconds(60);
    /** Issue keys kept per host: more than this is shown as this many. */
    static final int MAX_PER_HOST = 200;

    private final Function<Set<String>, List<AuditIssue>> existing;
    private final Function<String, List<String>> hostsOf;
    private final Predicate<String> known;
    private final BiConsumer<Runnable, Duration> later;
    private final Runnable changed;
    private final BiConsumer<String, Throwable> error;
    private final AtomicBoolean logged = new AtomicBoolean();
    /** Issue keys per host, for rows of the table only. */
    private final ConcurrentHashMap<String, Set<String>> keys = new ConcurrentHashMap<>();
    /** Hosts whose issues in Burp were read. */
    private final Set<String> loaded = ConcurrentHashMap.newKeySet();
    /** Guarded by this: domains with a read waiting, and domains read at least once. */
    private final Set<String> queued = new HashSet<>();
    private final Set<String> readOnce = new HashSet<>();
    private volatile boolean closed;

    /**
     * {@code existing} walks Burp's issues under the given site map roots (one walk), {@code hostsOf} lists the hosts of a
     * domain, {@code known} says a host has a row, {@code later} runs a task on the Burp thread after a delay and
     * {@code changed} hears a new count, on any thread.
     */
    BurpFindings(Function<Set<String>, List<AuditIssue>> existing, Function<String, List<String>> hostsOf,
            Predicate<String> known, BiConsumer<Runnable, Duration> later, Runnable changed,
            BiConsumer<String, Throwable> error) {
        this.error = error;
        this.existing = existing;
        this.hostsOf = hostsOf;
        this.known = known;
        this.later = later;
        this.changed = changed;
    }

    /** Reads on {@code burpThread} after the delays of the shared {@code timer}; rows come from {@code store}. */
    public BurpFindings(MontoyaApi api, ResultStore store, Executor burpThread, ScheduledExecutorService timer, Runnable changed,
            BiConsumer<String, Throwable> error) {
        this(roots -> BurpIssues.existing(api, roots), d -> store.domain(d).stream().map(HostResult::host).toList(),
                h -> store.peek(h).isPresent(), (task, delay) -> SharedTimer.later(timer, () -> burpThread.execute(task), delay),
                changed, error);
    }

    /** The issues counted for a host, or -1 while none were read and none were reported. */
    public int count(String host) {
        Set<String> k = keys.get(host);
        if (k != null) {
            return k.size();
        }
        return loaded.contains(host) ? 0 : -1;
    }

    /** The domain is on screen: its hosts not read yet are read on the Burp thread, in one walk. */
    public void shown(String domain) {
        Duration delay;
        synchronized (this) {
            if (closed || !queued.add(domain)) {
                return;
            }
            delay = readOnce.contains(domain) ? REWALK_DELAY : SHOW_DELAY;
        }
        later.accept(() -> read(domain), delay);
    }

    /** The scanner's issue handler: Burp's own threads, so only counts and a redraw request. */
    public void handle(AuditIssue issue) {
        try {
            if (!closed && add(issue)) {
                changed.run();
            }
        } catch (RuntimeException e) {
            // Burp's own thread: never throw back, and log only the first failure.
            if (!logged.getAndSet(true)) {
                error.accept("Hirdman Radar: Burp issues count skipped an issue", e);
            }
        }
    }

    /** Extension unload: nothing more is read or counted. */
    public void close() {
        closed = true;
        keys.clear();
        loaded.clear();
    }

    private void read(String domain) {
        try {
            if (closed) {
                return;
            }
            List<String> hosts = hostsOf.apply(domain).stream().map(h -> h.toLowerCase(Locale.ROOT)).filter(h -> !loaded.contains(h))
                    .toList();
            if (hosts.isEmpty()) {
                return;
            }
            for (AuditIssue issue : existing.apply(hosts.stream().map(IssuePlanner::baseUrl).collect(Collectors.toSet()))) {
                add(issue);
            }
            loaded.addAll(hosts);
            if (!closed) {
                changed.run();
            }
        } finally {
            synchronized (this) {
                queued.remove(domain);
                readOnce.add(domain);
            }
        }
    }

    /** Whether the issue is new to the counts. */
    private boolean add(AuditIssue issue) {
        AuditIssueSeverity severity = issue.severity();
        String name = issue.name();
        if ((severity != AuditIssueSeverity.HIGH && severity != AuditIssueSeverity.MEDIUM) || IssuePlanner.isRadar(name)) {
            return false;
        }
        String baseUrl = issue.baseUrl();
        int end = BurpSiteMap.authorityEnd(baseUrl);
        if (end < 0) {
            return false;
        }
        String host = BurpSiteMap.host(baseUrl.substring(0, end).toLowerCase(Locale.ROOT));
        if (!known.test(host)) {
            return false;
        }
        Set<String> set = keys.computeIfAbsent(host, h -> ConcurrentHashMap.newKeySet());
        return set.size() < MAX_PER_HOST && set.add(IssueSpec.key(name, baseUrl));
    }
}
