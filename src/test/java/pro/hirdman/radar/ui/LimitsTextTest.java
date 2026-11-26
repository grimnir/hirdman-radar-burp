package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Optional;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.Meta.Limits;

class LimitsTextTest {

    @Test
    void freeLimitsLine() {
        assertEquals(Optional.of("Free limits: up to 50 hosts per check and 300 per hour from your address."),
                LimitsText.of(new Limits(50, 1.5, 300)));
        assertEquals(Optional.empty(), LimitsText.of(new Limits(400, 1.5, 0)));
        assertEquals(Optional.empty(), LimitsText.of(null));
    }

    @Test
    void theLineCountsTheHostsLeftWhenTheServerSaysSo() {
        assertEquals(Optional.of("Free limits: 50 per check, 300 per hour; 240 left now, +5 a minute"),
                LimitsText.of(new Limits(50, 1.5, 300, 240)));
        assertEquals(Optional.of("Free limits: 50 per check, 300 per hour; 0 left now, +5 a minute"),
                LimitsText.of(new Limits(50, 1.5, 300, 0)));
        assertEquals(Optional.of("Free limits: 50 per check, 100 per hour; 7 left now, +1.7 a minute"),
                LimitsText.of(new Limits(50, 1.5, 100, 7)));
        // No hosts_left (older server): the old line. No hourly limit (a key): no line.
        assertEquals(Optional.of("Free limits: up to 50 hosts per check and 300 per hour from your address."),
                LimitsText.of(new Limits(50, 1.5, 300, null)));
        assertEquals(Optional.empty(), LimitsText.of(new Limits(400, 1.5, 0, 12)));
    }

    @Test
    void theEstimateComparesTheHostsWithWhatIsLeft() {
        assertEquals(Optional.of("Estimate: up to 120 hosts of the 240 left this hour."),
                LimitsText.estimate(120, new Limits(50, 1.5, 300, 240)));
        assertEquals(Optional.of("Estimate: up to 1 host of the 1 left this hour."), LimitsText.estimate(1, new Limits(50, 1.5, 300, 1)));
        assertEquals(Optional.of("Estimate: up to 300 hosts, but only 40 are left this hour; the rest stay Not checked yet."),
                LimitsText.estimate(300, new Limits(50, 1.5, 300, 40)));
        assertEquals(Optional.empty(), LimitsText.estimate(0, new Limits(50, 1.5, 300, 40)));
        assertEquals(Optional.empty(), LimitsText.estimate(10, new Limits(50, 1.5, 300, null)));
        assertEquals(Optional.empty(), LimitsText.estimate(10, new Limits(400, 1.5, 0, 5)));
        assertEquals(Optional.empty(), LimitsText.estimate(10, null));
    }
}
