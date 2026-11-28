package pro.hirdman.radar.burp;

import burp.api.montoya.scope.ScopeChange;
import burp.api.montoya.scope.ScopeChangeHandler;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.function.ToIntFunction;
import pro.hirdman.radar.issues.IssueOptions;
import pro.hirdman.radar.issues.IssuePlanner;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;

/**
 * After a scope change, checked rows that came into scope may now be due their issues. Only those are offered: rows in
 * scope before got theirs at their check, and offering them again would bring back issues deleted in Burp as false ones
 * ("Create issues for selected hosts" does that on purpose). With out-of-scope hosts included every issue was created at
 * the check, so there is no pass at all. The pass runs off Burp's thread.
 */
public final class ScopeIssues implements ScopeChangeHandler {

    /** "Add to scope" on many hosts makes one change per host: they are gathered this long into one pass. */
    static final Duration GATHER = Duration.ofSeconds(1);

    private final Supplier<List<HostResult>> rows;
    private final Supplier<IssueOptions> options;
    private final Predicate<String> inScope;
    private final ToIntFunction<List<HostResult>> reportAll;
    private final Executor executor;
    private final BiConsumer<String, Throwable> error;
    private final BiConsumer<Runnable, Duration> later;
    private final AtomicBoolean pending = new AtomicBoolean();
    /** Guarded by this: whether each checked host was in scope when last looked at. */
    private final Map<String, Boolean> known = new HashMap<>();
    /** Guarded by this: {@link #known} holds the scope of the saved rows. */
    private boolean seeded;

    /** {@code inScope} asks Burp about a base URL; {@code later} runs a task after a delay, without blocking the caller. */
    public ScopeIssues(Supplier<List<HostResult>> rows, Supplier<IssueOptions> options, Predicate<String> inScope,
            ToIntFunction<List<HostResult>> reportAll, Executor executor, BiConsumer<String, Throwable> error,
            BiConsumer<Runnable, Duration> later) {
        this.rows = rows;
        this.options = options;
        this.inScope = inScope;
        this.reportAll = reportAll;
        this.executor = executor;
        this.error = error;
        this.later = later;
    }

    /**
     * Once the saved results are in: notes the scope of every checked row on the executor, whatever the settings say now, so
     * a host that comes into scope after the issue settings change still gets its issue.
     */
    public void seed() {
        try {
            executor.execute(this::seedNow);
        } catch (RejectedExecutionException e) {
            // Unloading.
        }
    }

    private void seedNow() {
        try {
            note();
        } catch (RuntimeException e) {
            error.accept("Hirdman Radar: issues after a scope change could not be created", e);
        }
    }

    /**
     * Scope edits come in bursts: changes made while a pass waits are covered by that pass. When no pass can create an issue
     * (out-of-scope hosts included, or no automatic issues), nothing is scheduled at all.
     */
    @Override
    public void scopeChanged(ScopeChange change) {
        if (!passCanFollow()) {
            return;
        }
        if (pending.compareAndSet(false, true)) {
            later.accept(this::queuePass, GATHER);
        }
    }

    /** On Burp's thread: the settings only, no row and no scope question. A failed read leaves the decision to the pass. */
    private boolean passCanFollow() {
        try {
            IssueOptions o = options.get();
            return o.auto() && !o.includeOutOfScope();
        } catch (RuntimeException e) {
            return true;
        }
    }

    private void queuePass() {
        try {
            executor.execute(this::pass);
        } catch (RejectedExecutionException e) {
            pending.set(false);
        }
    }

    // Only the issues matter here, not how many were made.
    @SuppressWarnings("ReturnValueIgnored")
    private void pass() {
        pending.set(false);
        List<HostResult> due = List.of();
        try {
            IssueOptions o = options.get();
            if (!o.auto() || o.includeOutOfScope()) {
                return;
            }
            due = cameIn();
            if (!due.isEmpty()) {
                reportAll.applyAsInt(due);
            }
        } catch (RuntimeException e) {
            // Offered again on the next change.
            forget(due);
            error.accept("Hirdman Radar: issues after a scope change could not be created", e);
        }
    }

    /** Checked rows in scope now that were not before; a row not looked at yet counts as out. The first call only notes. */
    private synchronized List<HostResult> cameIn() {
        if (!seeded) {
            note();
            return List.of();
        }
        List<HostResult> due = new ArrayList<>();
        for (HostResult r : rows.get()) {
            if (r.status() == HostStatus.CHECKED) {
                boolean now = inScope(r.host());
                Boolean before = known.put(r.host(), now);
                if (now && !Boolean.TRUE.equals(before)) {
                    due.add(r);
                }
            }
        }
        return due;
    }

    private synchronized void note() {
        for (HostResult r : rows.get()) {
            if (Thread.currentThread().isInterrupted()) {
                // Unload stops the Burp thread.
                return;
            }
            if (r.status() == HostStatus.CHECKED) {
                known.put(r.host(), inScope(r.host()));
            }
        }
        seeded = true;
    }

    private synchronized void forget(List<HostResult> due) {
        due.forEach(r -> known.put(r.host(), false));
    }

    private boolean inScope(String host) {
        try {
            return inScope.test(IssuePlanner.baseUrl(host));
        } catch (RuntimeException e) {
            return false;
        }
    }
}
