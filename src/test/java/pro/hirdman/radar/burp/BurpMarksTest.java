package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class BurpMarksTest {

    @Test
    void communityHasNoBurpIssuesAndABackedOffCopyNoTraffic() {
        BurpMarks none = new BurpMarks(null, null);
        assertFalse(none.hasBurpIssues());
        assertEquals(-1, none.burpIssues("a.example.com"));
        assertNull(none.traffic("a.example.com"));
        none.shown("example.com");
    }

    @Test
    void partsAnswerForTheirColumns() {
        List<String> shown = new java.util.ArrayList<>();
        BurpFindings findings = new BurpFindings(roots -> List.of(), d -> List.of("a.example.com"), h -> true,
                (task, delay) -> shown.add(delay.toString()), () -> { }, (m, e) -> { });
        HostTraffic traffic = new HostTraffic((h, stop) -> true, Set.of("a.example.com")::contains, (task, delay) -> { }, () -> { }, m -> { },
                (m, e) -> { }, () -> 0);
        BurpMarks marks = new BurpMarks(findings, traffic);
        assertTrue(marks.hasBurpIssues());
        assertEquals(-1, marks.burpIssues("a.example.com"));
        assertNull(marks.traffic("a.example.com"));
        traffic.seen("a.example.com");
        assertEquals(Boolean.TRUE, marks.traffic("a.example.com"));
        marks.shown("example.com");
        assertEquals(1, shown.size());
    }
}
