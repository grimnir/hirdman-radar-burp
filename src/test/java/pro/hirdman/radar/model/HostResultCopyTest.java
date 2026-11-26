package pro.hirdman.radar.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.model.HostResult.Previous;

/** A copy that changes one field of a row keeps all the others, including fields added later. */
class HostResultCopyTest {

    static final Instant T = Instant.parse("2026-11-17T10:00:00Z");

    /** Every field set to something other than its default. */
    static final HostResult FULL = new HostResult("example.com", "example.com", HostStatus.CHECKED, 1, 2, 3, 4,
            List.of(ResultStoreTest.finding("stealer", "high")), T, List.of(new BreachSource("S", "2024", 1)),
            new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/login"), true,
            new Previous(1, 1, 1, 1, T.minusSeconds(60), true), true, 3);

    @Test
    void theFixtureSetsEveryField() throws Exception {
        for (RecordComponent c : HostResult.class.getRecordComponents()) {
            Object v = c.getAccessor().invoke(FULL);
            assertTrue(v != null && !Boolean.FALSE.equals(v) && !(v instanceof List<?> l && l.isEmpty()), c.getName());
        }
    }

    @Test
    void everyWithMethodKeepsTheFieldsItDoesNotChange() throws Exception {
        int seen = 0;
        for (Method m : HostResult.class.getMethods()) {
            if (!m.getName().startsWith("with") || m.getParameterCount() != 1) {
                continue;
            }
            String field = m.getName().substring(4, 5).toLowerCase(Locale.ROOT) + m.getName().substring(5);
            Object same = HostResult.class.getMethod(field).invoke(FULL);
            assertEquals(FULL, m.invoke(FULL, same), m.getName());
            seen++;
        }
        assertTrue(seen >= 3, "withLogin, withPrevious, withPriority");
    }

    @Test
    void aRootWithALoginPageKeepsItsMarkThroughScansAndNotes() {
        ResultStore s = new ResultStore();
        s.apply("example.com", new Check(true, "example.com", 0, 0, 11850, 0, 0, true,
                List.of(ResultStoreTest.finding("breached_db_records", "low"))), T);
        s.noteLogin("example.com", new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/login"));
        assertTrue(s.host("example.com").orElseThrow().wholeDomain());
        // A second domain scan, then a host check of the same name.
        s.apply("example.com", new Check(true, "example.com", 0, 0, 11900, 0, 0, true,
                List.of(ResultStoreTest.finding("breached_db_records", "low"))), T.plusSeconds(60));
        HostResult scanned = s.host("example.com").orElseThrow();
        assertTrue(scanned.wholeDomain());
        assertEquals("DB records +50", scanned.changeText());
        HostResult host = s.apply("example.com", new Check(false, "example.com", 0, 0, 150, 0, 0, true,
                List.of(ResultStoreTest.finding("breached_db_records", "low"))), T.plusSeconds(120)).orElseThrow();
        assertFalse(host.wholeDomain());
        assertEquals("", host.changeText());
    }

    @Test
    void aNotedLoginKeepsThePriority() {
        ResultStore s = new ResultStore();
        s.found("example.com", List.of("vpn.example.com"), java.util.Map.of("vpn.example.com", 3));
        s.noteLogin("vpn.example.com", new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "/login"));
        assertEquals(3, s.host("vpn.example.com").orElseThrow().priority());
    }
}
