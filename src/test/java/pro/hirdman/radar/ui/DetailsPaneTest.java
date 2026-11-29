package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;

class DetailsPaneTest {

    static final Instant AT = Instant.parse("2026-11-17T14:02:33Z");

    final AtomicReference<Instant> now = new AtomicReference<>(AT.plus(Duration.ofMinutes(5)));
    final DetailsPane pane = new DetailsPane(LoginView.none(), () -> { }, now::get);

    /** A saved result the server gave: its text says how long ago it was checked. */
    static HostResult saved(int stealer) {
        return new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, stealer, 0, 0, 0, List.of(), AT, List.of(),
                null, true, null, false, null);
    }

    @Test
    void theSameRowAgainKeepsTheTextAndTheSelectionAsTimePasses() {
        pane.show(List.of(saved(3)));
        String shown = pane.text.getText();
        assertTrue(shown.contains("Checked 5 min ago"), shown);
        pane.text.select(0, 15);
        now.set(AT.plus(Duration.ofMinutes(9)));
        pane.show(List.of(saved(3)));
        assertEquals(shown, pane.text.getText());
        assertEquals(0, pane.text.getSelectionStart());
        assertEquals(15, pane.text.getSelectionEnd());
    }

    @Test
    void aChangedRowGetsTheNewTextWithTheTimeNow() {
        pane.show(List.of(saved(3)));
        now.set(AT.plus(Duration.ofMinutes(9)));
        pane.show(List.of(saved(4)));
        assertTrue(pane.text.getText().contains("Infostealer: 4."), pane.text.getText());
        assertTrue(pane.text.getText().contains("Checked 9 min ago"), pane.text.getText());
    }
}
