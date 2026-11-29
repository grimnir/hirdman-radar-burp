package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.model.Triage.Status;

class TriageTest {

    static final Instant T1 = Instant.parse("2026-11-17T10:00:00Z");
    static final Instant T2 = Instant.parse("2026-11-17T11:00:00Z");

    @Test
    void theStatusesAreThoseOfOrganizerWithoutPostponed() {
        assertEquals(List.of("New", "In progress", "Done", "Ignored", "Reported"),
                java.util.Arrays.stream(Status.values()).map(Status::label).toList());
        assertEquals("In progress", Status.IN_PROGRESS.toString());
        assertSame(Status.NEW, Triage.NONE.status());
        assertEquals("", Triage.NONE.note());
        assertTrue(Triage.NONE.isDefault());
    }

    @Test
    void aNoteIsCutAtFiveHundredCharactersAndTidied() {
        Triage t = new Triage(Status.DONE, "x".repeat(900));
        assertEquals(500, t.note().length());
        // A pair of surrogates is never cut in half.
        String pairs = "a" + "😀".repeat(300);
        assertEquals(499, new Triage(Status.NEW, pairs).note().length());
        assertEquals("a\nb\tc", new Triage(Status.NEW, "a\r\nb\tc\u0007\u0000").note());
        assertEquals("kept", new Triage(Status.NEW, "  kept \n").note());
        assertEquals(Triage.NONE, new Triage(Status.NEW, "  \n "));
        assertFalse(new Triage(Status.NEW, "n").isDefault());
        assertFalse(new Triage(Status.IGNORED, "").isDefault());
    }

    @Test
    void aStatusIsFoundByItsCodeAndAnUnknownOneIsNew() {
        assertSame(Status.IN_PROGRESS, Status.parse("IN_PROGRESS"));
        assertSame(Status.NEW, Status.parse("LATER"));
        assertSame(Status.NEW, Status.parse(null));
        assertEquals("in_progress", Status.IN_PROGRESS.code());
    }

    @Test
    void aCheckKeepsTheTriageOfTheRow() {
        ResultStore s = new ResultStore();
        s.apply("example.com", ResultStoreTest.check("a.example.com", true, 1), T1);
        s.triage(List.of("a.example.com"), t -> new Triage(Status.REPORTED, "sent to the client"));
        HostResult again = s.apply("example.com", ResultStoreTest.check("a.example.com", true, 5), T2).orElseThrow();
        assertEquals(new Triage(Status.REPORTED, "sent to the client"), again.triage());
        assertEquals(again, s.host("a.example.com").orElseThrow());
    }

    @Test
    void aLoginPageAndAPriorityKeepTheTriage() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("a.example.com"));
        s.triage(List.of("a.example.com"), t -> new Triage(Status.DONE, "n"));
        s.noteLogin("a.example.com", ResultStoreTest.FORM);
        s.found("example.com", List.of("a.example.com"), Map.of("a.example.com", 3));
        assertEquals(new Triage(Status.DONE, "n"), s.host("a.example.com").orElseThrow().triage());
    }

    @Test
    void settingTheTriageTellsTheListenersAndSkipsUnknownHostsAndNoChange() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("a.example.com", "b.example.com"));
        List<Object> heard = new ArrayList<>();
        s.addDomainListener(heard::add);
        assertEquals(1, s.triage(List.of("a.example.com", "gone.example.com"), t -> new Triage(Status.IGNORED, t.note())));
        assertEquals(1, heard.size());
        assertEquals(Status.IGNORED, s.host("a.example.com").orElseThrow().triage().status());
        assertEquals(Status.NEW, s.host("b.example.com").orElseThrow().triage().status());
        assertEquals(0, s.triage(List.of("a.example.com"), t -> new Triage(Status.IGNORED, "")));
        assertEquals(1, heard.size(), "nothing changed, nothing heard");
    }

    @Test
    void removingTheRowDropsTheTriage() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("a.example.com"));
        s.triage(List.of("a.example.com"), t -> new Triage(Status.DONE, "n"));
        s.remove(List.of("a.example.com"));
        s.found("example.com", List.of("a.example.com"));
        assertEquals(Triage.NONE, s.host("a.example.com").orElseThrow().triage());
    }

    @Test
    void aNewerImportedCheckKeepsTheTriageOfTheProject() {
        ResultStore s = new ResultStore();
        s.apply("example.com", ResultStoreTest.check("a.example.com", true, 1), T1);
        s.triage(List.of("a.example.com"), t -> new Triage(Status.IN_PROGRESS, "call them"));
        HostResult newer = new HostResult("a.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), T2);
        assertEquals(1, s.merge(List.of(newer)).updated());
        assertEquals(new Triage(Status.IN_PROGRESS, "call them"), s.host("a.example.com").orElseThrow().triage());
        assertNull(newer.login());
    }

    @Test
    void aSavedTriageSurvivesACheckThatLandedWhileTheProjectLoaded() {
        ResultStore s = new ResultStore();
        s.apply("example.com", ResultStoreTest.check("a.example.com", true, 1), T2);
        s.apply("example.com", ResultStoreTest.check("b.example.com", true, 1), T2);
        s.triage(List.of("b.example.com"), t -> new Triage(Status.IGNORED, "set during the load"));
        HostResult a = new HostResult("a.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), T1)
                .withTriage(new Triage(Status.DONE, "saved"));
        HostResult b = new HostResult("b.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), T1)
                .withTriage(new Triage(Status.REPORTED, "saved too"));
        List<Object> heard = new ArrayList<>();
        s.addDomainListener(heard::add);
        s.restore(List.of(a, b));
        HostResult live = s.host("a.example.com").orElseThrow();
        assertEquals(new Triage(Status.DONE, "saved"), live.triage());
        assertEquals(T2, live.checkedAt(), "the newer live check stays");
        assertEquals(new Triage(Status.IGNORED, "set during the load"), s.host("b.example.com").orElseThrow().triage());
        assertEquals(1, heard.size());
    }
}
