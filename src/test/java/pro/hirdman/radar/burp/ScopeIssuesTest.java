package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.issues.IssueOptions;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.Risk;

class ScopeIssuesTest {

    static HostResult row(String host, HostStatus status) {
        return new HostResult(host, "example.com", status, 1, 0, 0, 0, List.of(), Instant.EPOCH);
    }

    final HostResult a = row("a.example.com", HostStatus.CHECKED);
    final HostResult b = row("b.example.com", HostStatus.CHECKED);
    final HostResult clean = row("c.example.com", HostStatus.CLEAN);
    List<HostResult> rows = List.of(a, b, clean);
    final List<List<HostResult>> reported = new ArrayList<>();
    final List<String> errors = new ArrayList<>();
    final List<Throwable> causes = new CopyOnWriteArrayList<>();
    /** Base URLs in scope now. */
    final Set<String> scope = new HashSet<>();
    final List<String> asked = new ArrayList<>();
    int rowReads;
    boolean auto = true;
    boolean includeOutOfScope;
    RuntimeException failure;
    final List<Duration> delays = new ArrayList<>();

    /** Burp's logToError(String, Throwable): the message and its cause apart. */
    void error(String message, Throwable cause) {
        errors.add(message);
        causes.add(cause);
    }

    ScopeIssues scopeIssues(Executor executor) {
        return scopeIssues(executor, (task, delay) -> {
            delays.add(delay);
            task.run();
        });
    }

    ScopeIssues scopeIssues(Executor executor, java.util.function.BiConsumer<Runnable, Duration> later) {
        return new ScopeIssues(() -> {
            rowReads++;
            return rows;
        }, () -> new IssueOptions(auto, includeOutOfScope, Risk.LOW, null), url -> {
            asked.add(url);
            return scope.contains(url);
        }, all -> {
            if (failure != null) {
                throw failure;
            }
            reported.add(all);
            return all.size();
        }, executor, this::error, later);
    }

    /** Seeded with a in scope and b out. */
    ScopeIssues seeded(Executor executor) {
        scope.add("https://a.example.com/");
        ScopeIssues s = scopeIssues(executor);
        s.seed();
        return s;
    }

    @Test
    void aScopeChangeOffersOnlyRowsThatCameIntoScope() {
        // Rows in scope before got their issues at their check; offering them again would bring back deleted ones.
        ScopeIssues s = seeded(Runnable::run);
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(List.of(b)), reported);
        // Nothing came in: no issues are asked for.
        s.scopeChanged(null);
        assertEquals(1, reported.size());
        // Out and in again counts as coming in.
        scope.remove("https://b.example.com/");
        s.scopeChanged(null);
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(List.of(b), List.of(b)), reported);
    }

    @Test
    void onlyCheckedRowsAreAskedAboutScope() {
        seeded(Runnable::run).scopeChanged(null);
        assertEquals(List.of("https://a.example.com/", "https://b.example.com/", "https://a.example.com/", "https://b.example.com/"),
                asked);
    }

    @Test
    void aRowCheckedAfterTheSeedCountsAsOutUntilSeenInScope() {
        ScopeIssues s = seeded(Runnable::run);
        HostResult d = row("d.example.com", HostStatus.CHECKED);
        rows = List.of(a, b, d);
        scope.add("https://d.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(List.of(d)), reported);
    }

    @Test
    void withOutOfScopeHostsIncludedThereIsNoPassAtAll() {
        // The default: every issue was created at the check, whatever the scope.
        List<Runnable> queued = new ArrayList<>();
        ScopeIssues s = seeded(queued::add);
        queued.remove(0).run();
        rowReads = 0;
        asked.clear();
        includeOutOfScope = true;
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(), delays, "not even the timer hop");
        assertEquals(List.of(), queued, "nor a task on the Burp thread");
        assertEquals(List.of(), reported);
        assertEquals(0, rowReads, "no row is read and Burp is asked nothing");
        assertEquals(List.of(), asked);
    }

    @Test
    void nothingWhenIssuesAreNotCreatedAutomatically() {
        ScopeIssues s = seeded(Runnable::run);
        asked.clear();
        auto = false;
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(), delays);
        assertEquals(List.of(), reported);
        assertEquals(List.of(), asked);
    }

    @Test
    void aHostThatComesIntoScopeAfterOutOfScopeHostsAreExcludedGetsItsIssue() {
        // The setting was on when the project opened, and turned off later.
        includeOutOfScope = true;
        ScopeIssues s = seeded(Runnable::run);
        includeOutOfScope = false;
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(List.of(b)), reported);
    }

    @Test
    void aHostThatComesIntoScopeAfterAutomaticIssuesAreTurnedOnGetsItsIssue() {
        auto = false;
        ScopeIssues s = seeded(Runnable::run);
        auto = true;
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(List.of(b)), reported);
    }

    @Test
    void theSeedRunsOnTheExecutor() {
        List<Runnable> queued = new ArrayList<>();
        ScopeIssues s = scopeIssues(queued::add);
        s.seed();
        assertEquals(0, rowReads, "the caller never waits on Burp");
        assertEquals(1, queued.size());
        queued.remove(0).run();
        assertEquals(1, rowReads);
    }

    @Test
    void withoutASeedTheFirstPassOnlyNotesTheScope() {
        // The setting was on when the project opened, so nothing was seeded: issues deleted in Burp stay deleted.
        ScopeIssues s = scopeIssues(Runnable::run);
        scope.add("https://a.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(), reported);
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of(List.of(b)), reported);
    }

    @Test
    void aBurstOfChangesWaitsASecondAndMakesOnePass() {
        List<Runnable> waiting = new ArrayList<>();
        scope.add("https://a.example.com/");
        ScopeIssues s = scopeIssues(Runnable::run, (task, delay) -> {
            delays.add(delay);
            waiting.add(task);
        });
        s.seed();
        scope.add("https://b.example.com/");
        for (int i = 0; i < 20; i++) {
            s.scopeChanged(null);
        }
        assertEquals(List.of(Duration.ofSeconds(1)), delays);
        assertEquals(List.of(), reported);
        waiting.get(0).run();
        assertEquals(List.of(List.of(b)), reported);
        s.scopeChanged(null);
        assertEquals(2, waiting.size());
    }

    @Test
    void changesWhileAPassWaitsMakeOnePass() {
        List<Runnable> queued = new ArrayList<>();
        ScopeIssues s = seeded(queued::add);
        queued.remove(0).run();
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        s.scopeChanged(null);
        s.scopeChanged(null);
        assertEquals(1, queued.size());
        queued.remove(0).run();
        assertEquals(1, reported.size());
        s.scopeChanged(null);
        assertEquals(1, queued.size());
    }

    @Test
    void aFailedPassIsLoggedAndTheNextChangeRunsAgain() {
        failure = new IllegalStateException("site map busy");
        ScopeIssues s = seeded(Runnable::run);
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        assertEquals(List.of("Hirdman Radar: issues after a scope change could not be created"), errors);
        assertSame(failure, causes.get(0));
        failure = null;
        s.scopeChanged(null);
        assertEquals(List.of(List.of(b)), reported, "rows of a failed pass are offered again");
    }

    @Test
    void aScopeErrorCountsAsOutOfScope() {
        ScopeIssues s = new ScopeIssues(() -> rows, () -> new IssueOptions(true, false, Risk.LOW, null), url -> {
            throw new IllegalStateException("scope broke");
        }, all -> {
            reported.add(all);
            return all.size();
        }, Runnable::run, this::error, (task, delay) -> task.run());
        s.seed();
        s.scopeChanged(null);
        assertEquals(List.of(), reported);
        assertEquals(List.of(), errors);
    }

    @Test
    void aRefusedPassDoesNotBlockLaterOnes() {
        boolean[] refuse = {true};
        scope.add("https://a.example.com/");
        ScopeIssues s = scopeIssues(r -> {
            if (refuse[0]) {
                throw new RejectedExecutionException("unloading");
            }
            r.run();
        });
        refuse[0] = false;
        s.seed();
        refuse[0] = true;
        scope.add("https://b.example.com/");
        s.scopeChanged(null);
        refuse[0] = false;
        s.scopeChanged(null);
        assertEquals(List.of(List.of(b)), reported);
    }
}
