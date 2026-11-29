package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import javax.swing.JButton;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.jobs.Job;
import pro.hirdman.radar.jobs.JobKind;
import pro.hirdman.radar.jobs.JobState;
import pro.hirdman.radar.jobs.TestJobs;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.ResultStore;

class DoneLineTest {

    final ResultStore store = new ResultStore();
    final DoneLine line = new DoneLine();

    void checked(String host, boolean leaks) {
        List<Finding> f = leaks ? List.of(new Finding("k", "high", "tentative", "Leak", "", "", "")) : List.of();
        store.apply("example.com", new Check(false, host, 0, 0, 0, 0, 1, true, f), Instant.EPOCH);
    }

    @Test
    void aFinishedDomainCheckStaysUntilClosed() {
        checked("a.example.com", true);
        checked("b.example.com", false);
        checked("c.example.com", false);
        Job running = TestJobs.job(JobKind.FIND_AND_CHECK, "example.com", List.of(), JobState.RUNNING, "Checking");
        line.show(List.of(running), store::domain);
        assertFalse(line.panel.isVisible());
        TestJobs.update(running, JobState.DONE, "Done");
        line.show(List.of(running), store::domain);
        assertTrue(line.panel.isVisible());
        assertEquals("Done: example.com, 1 of 3 hosts with leaks.", line.label.getText());
        assertEquals(Boolean.TRUE, line.label.getClientProperty("html.disable"));
        // The job leaving the strip does not take the line with it.
        line.show(List.of(), store::domain);
        assertTrue(line.panel.isVisible());
        line.closeButton.doClick(0);
        assertFalse(line.panel.isVisible());
        line.show(List.of(running), store::domain);
        assertFalse(line.panel.isVisible());
    }

    @Test
    void otherJobsAndFailuresShowNothing() {
        line.show(List.of(TestJobs.job(JobKind.FIND_SUBDOMAINS, "example.com", List.of(), JobState.DONE, "Done"),
                TestJobs.job(JobKind.CHECK_HOSTS, null, List.of("a.example.com"), JobState.DONE, "Done"),
                TestJobs.job(JobKind.FIND_AND_CHECK, "example.com", List.of(), JobState.FAILED, "Failed")), store::domain);
        assertFalse(line.panel.isVisible());
        assertEquals("Done: example.com, 0 of 1 host with leaks.", DoneLine.text("example.com", 0, 1));
    }

    @Test
    void aSavedScanShowsItsLineAndAFreshCheckButton() {
        List<String> asked = new java.util.ArrayList<>();
        line.onFresh = asked::add;
        String status = "Saved scan from 2026-11-18, nothing was checked now. 3 hosts, 1 with leaks.";
        Job saved = TestJobs.job(JobKind.SAVED_SCAN, "example.com", List.of(), JobState.DONE, status);
        assertFalse(line.freshButton.isVisible());
        line.show(List.of(saved), store::domain);
        assertTrue(line.panel.isVisible());
        assertEquals(status, line.label.getText());
        assertTrue(line.freshButton.isVisible());
        assertEquals("Fresh check", line.freshButton.getText());
        assertTrue(line.freshButton.getToolTipText().contains("Hosts checked in the last 24 h are not sent again"));
        assertFalse(line.freshButton.getToolTipText().contains("\u2014"));
        line.freshButton.doClick(0);
        assertEquals(List.of("example.com"), asked);
    }

    @Test
    void noSavedScanOffersTheNormalCheck() {
        Job none = TestJobs.job(JobKind.SAVED_SCAN, "example.com", List.of(), JobState.DONE,
                "No saved scan of example.com in the last 7 days. Nothing was checked.");
        line.show(List.of(none), store::domain);
        assertEquals("No saved scan of example.com in the last 7 days. Nothing was checked.", line.label.getText());
        assertEquals("Find and check", line.freshButton.getText());
        assertTrue(line.freshButton.isVisible());
    }

    @Test
    void aDomainCheckAfterASavedScanTakesTheFreshButtonAway() {
        Job saved = TestJobs.job(JobKind.SAVED_SCAN, "example.com", List.of(), JobState.DONE, "Saved scan, nothing was checked now.");
        line.show(List.of(saved), store::domain);
        assertTrue(line.freshButton.isVisible());
        Job check = TestJobs.job(JobKind.FIND_AND_CHECK, "example.com", List.of(), JobState.DONE, "Done");
        line.show(List.of(saved, check), store::domain);
        assertFalse(line.freshButton.isVisible());
    }

    @Test
    void aFailedSavedScanShowsNothing() {
        line.show(List.of(TestJobs.job(JobKind.SAVED_SCAN, "example.com", List.of(), JobState.FAILED, "Failed")), store::domain);
        assertFalse(line.panel.isVisible());
    }

    static HostResult row(String host, HostStatus status, boolean leaks, boolean login) {
        List<Finding> f = leaks ? List.of(new Finding("k", "high", "tentative", "Leak", "", "", "")) : List.of();
        HostResult r = new HostResult(host, "example.com", status, 0, 0, 0, 0, f, status == HostStatus.FOUND ? null : Instant.EPOCH);
        return login ? r.withLogin(new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/login")) : r;
    }

    final List<String> acted = new java.util.ArrayList<>();

    Job done(String status) {
        return TestJobs.job(JobKind.FIND_AND_CHECK, "example.com", List.of(), JobState.DONE, status);
    }

    List<String> links() {
        List<String> out = new java.util.ArrayList<>();
        for (java.awt.Component c : line.actions.getComponents()) {
            if (c instanceof JButton b && b.isVisible()) {
                out.add(b.getText());
            }
        }
        return out;
    }

    void wire() {
        line.onShowLogins = d -> acted.add("login " + d);
        line.onCheckImportant = (d, n) -> acted.add("important " + d + " " + n);
        line.onRetry = d -> acted.add("retry " + d);
    }

    @Test
    void aFinishedCheckOffersUpToThreeActionsWhereTheDataCallsForThem() {
        wire();
        line.allowed = n -> n;
        List<HostResult> rows = List.of(row("a.example.com", HostStatus.CHECKED, true, true), row("b.example.com", HostStatus.CHECKED, true, true),
                row("c.example.com", HostStatus.CLEAN, false, true), row("d.example.com", HostStatus.FOUND, false, false),
                row("e.example.com", HostStatus.FOUND, false, false), row("f.example.com", HostStatus.FOUND, false, false));
        Job job = done("Done");
        TestJobs.silent(job, 1);
        line.show(List.of(job), d -> rows);
        assertEquals(List.of("2 with login pages: show", "3 not checked: check the 3 most important",
                "1 source didn't answer: find again with Rescan"), links());
        for (java.awt.Component c : line.actions.getComponents()) {
            if (c instanceof JButton b) {
                b.doClick(0);
            }
        }
        assertEquals(List.of("login example.com", "important example.com 3", "retry example.com"), acted);
    }

    @Test
    void anActionThatHasNothingToDoIsNotOffered() {
        wire();
        line.allowed = n -> n;
        line.show(List.of(done("Done")), d -> List.of(row("a.example.com", HostStatus.CHECKED, true, false)));
        assertEquals(List.of(), links());
        assertFalse(line.actions.isVisible());
    }

    @Test
    void theCheckActionIsOnlyOfferedWhenAllTheHostsFitWhatIsLeft() {
        wire();
        List<HostResult> rows = List.of(row("d.example.com", HostStatus.FOUND, false, false), row("e.example.com", HostStatus.FOUND, false, false));
        line.allowed = n -> 0;
        line.show(List.of(done("Done")), d -> rows);
        assertEquals(List.of(), links());
        Job again = TestJobs.job(JobKind.FIND_AND_CHECK, "example.com", List.of(), JobState.DONE, "Done");
        line.allowed = n -> 1;
        line.show(List.of(again), d -> rows);
        assertEquals(List.of(), links());
        Job third = TestJobs.job(JobKind.FIND_AND_CHECK, "example.com", List.of(), JobState.DONE, "Done");
        line.allowed = n -> n;
        line.show(List.of(third), d -> rows);
        assertEquals(List.of("2 not checked: check the 2 most important"), links());
    }

    @Test
    void singularWordsAndANewJobReplaceTheActions() {
        wire();
        line.allowed = n -> n;
        Job one = done("Done");
        TestJobs.silent(one, 2);
        line.show(List.of(one), d -> List.of(row("a.example.com", HostStatus.CHECKED, true, true), row("d.example.com", HostStatus.FOUND, false, false)));
        assertEquals(List.of("1 with a login page: show", "1 not checked: check the most important", "2 sources didn't answer: find again with Rescan"),
                links());
        line.show(List.of(one, done("Done")), d -> List.of(row("a.example.com", HostStatus.CLEAN, false, false)));
        assertEquals(List.of(), links());
    }

    @Test
    void theSendingLinkGoesOnlyWhenTheTabSaysItQueuedAJob() {
        wire();
        line.allowed = n -> n;
        line.show(List.of(done("Done")), d -> List.of(row("d.example.com", HostStatus.FOUND, false, false)));
        assertEquals(1, links().size());
        ((JButton) line.actions.getComponent(0)).doClick(0);
        assertEquals(1, links().size(), "a refused send leaves the link");
        line.importantQueued();
        assertEquals(List.of(), links());
    }

    @Test
    void theFindAgainLinkStaysAfterAClick() {
        wire();
        Job job = done("Done");
        TestJobs.silent(job, 1);
        line.show(List.of(job), d -> List.of());
        ((JButton) line.actions.getComponent(0)).doClick(0);
        assertEquals(1, links().size());
    }

    @Test
    void aClickedActionGoesAndAClosedLineKeepsNone() {
        wire();
        line.allowed = n -> n;
        line.show(List.of(done("Done")), d -> List.of(row("a.example.com", HostStatus.CHECKED, true, true)));
        line.closeButton.doClick(0);
        assertFalse(line.panel.isVisible());
        Job saved = TestJobs.job(JobKind.SAVED_SCAN, "example.com", List.of(), JobState.DONE, "Saved scan.");
        line.show(List.of(saved), d -> List.of());
        assertEquals(List.of(), links());
    }
}
