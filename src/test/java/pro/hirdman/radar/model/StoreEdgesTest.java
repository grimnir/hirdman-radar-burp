package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.LoginPage.Kind;

/** Small paths of the store and its rows that the larger tests pass by. */
class StoreEdgesTest {

    static final LoginPage VPN = new LoginPage(Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login");

    @Test
    void aHostSkippedAtTheHourlyLimitIsAddedAsFoundOnce() {
        ResultStore s = new ResultStore();
        List<String> changed = new ArrayList<>();
        List<List<String>> found = new ArrayList<>();
        s.addDomainListener(d -> changed.addAll(d));
        s.addFoundListener(found::add);
        HostResult row = s.skipped("example.com", "Late.Example.com").orElseThrow();
        assertEquals("late.example.com", row.host());
        assertEquals("example.com", row.domain());
        assertEquals(HostStatus.FOUND, row.status());
        assertEquals(row, s.host("late.example.com").orElseThrow());
        assertEquals(List.of("example.com"), changed);
        assertEquals(List.of(List.of("late.example.com")), found);
        assertEquals(row, s.skipped("example.com", "late.example.com").orElseThrow());
        assertEquals(1, found.size(), "an existing row raises nothing");
        assertEquals(1, changed.size());
    }

    @Test
    void aSkippedHostWithoutADomainTakesItsBaseDomainAndABadNameIsIgnored() {
        ResultStore s = new ResultStore();
        assertEquals("example.com", s.skipped(null, "a.b.example.com").orElseThrow().domain());
        assertEquals(Optional.empty(), s.skipped("example.com", "bad host!"));
        assertEquals(1, s.all().size());
    }

    @Test
    void aLoginIsNotedOnlyForAKnownHostAndOnlyWhenItSaysMore() {
        ResultStore s = new ResultStore();
        assertFalse(s.noteLogin("bad host!", VPN));
        assertFalse(s.noteLogin("a.example.com", VPN), "no row, nothing to note on");
        s.found("example.com", List.of("a.example.com"));
        assertTrue(s.noteLogin("a.example.com", VPN));
        assertFalse(s.noteLogin("a.example.com", VPN), "the same page says nothing more");
        assertEquals(VPN, s.host("a.example.com").orElseThrow().login());
    }

    @Test
    void removingOneHostKeepsItsDomainUntilTheLastIsGone() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("a.example.com", "b.example.com"));
        s.remove(List.of("a.example.com"));
        assertEquals(List.of("example.com"), s.domains());
        assertEquals(List.of("b.example.com"), s.domain("example.com").stream().map(HostResult::host).toList());
        s.remove(List.of("b.example.com"));
        assertTrue(s.domains().isEmpty());
        s.found("example.com", List.of("c.example.com"));
        assertEquals(List.of("example.com"), s.domains());
    }

    @Test
    void aRowThatMovesToAnotherDomainLeavesTheOldOne() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("a.example.com"));
        s.put(HostResult.withoutCounts("a.example.com", "other.org", HostStatus.FOUND, null));
        assertEquals(List.of("other.org"), s.domains());
    }

    @Test
    void aChangeInOneCountIsNamed() {
        ResultStore s = new ResultStore();
        s.apply("example.com", PreviousCheckTest.counts("a.example.com", 1, 1, 1, 10), ResultStoreTest.T1);
        HostResult r = s.apply("example.com", PreviousCheckTest.counts("a.example.com", 1, 1, 1, 15), ResultStoreTest.T2).orElseThrow();
        assertEquals("DB records +5", r.changeText());
        HostResult w = s.apply("example.com", PreviousCheckTest.counts("a.example.com", 1, 4, 1, 15), PreviousCheckTest.T3).orElseThrow();
        assertEquals("Work +3", w.changeText());
    }

    @Test
    void aSignInPageNeedsAStatusBelowFourHundredOr401() {
        assertTrue(LoginPage.detect("/remote/login", 399, h -> null, () -> false).isPresent());
        assertTrue(LoginPage.detect("/remote/login", 400, h -> null, () -> false).isEmpty());
        assertTrue(LoginPage.detect("/remote/login", 401, h -> null, () -> false).isPresent());
    }
}
