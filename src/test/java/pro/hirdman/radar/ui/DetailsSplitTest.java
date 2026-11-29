package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.Component;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JLabel;
import javax.swing.JSplitPane;
import javax.swing.plaf.basic.BasicSplitPaneUI;
import org.junit.jupiter.api.Test;

class DetailsSplitTest {

    static DetailsSplit split(Integer saved, List<Integer> kept) {
        DetailsSplit s = new DetailsSplit(new JLabel("table"), new JLabel("details"), () -> saved, kept::add);
        s.setSize(800, 601);
        s.doLayout();
        return s;
    }

    static void release(DetailsSplit s) {
        Component divider = ((BasicSplitPaneUI) s.getUI()).getDivider();
        divider.dispatchEvent(new MouseEvent(divider, MouseEvent.MOUSE_RELEASED, 0, 0, 1, 1, 1, false));
    }

    @Test
    void theTableTakesThreeQuartersAndBothPartsFoldAway() {
        DetailsSplit s = split(null, new ArrayList<>());
        assertEquals(JSplitPane.VERTICAL_SPLIT, s.getOrientation());
        assertEquals(0.75, s.getResizeWeight());
        assertTrue(s.isOneTouchExpandable());
        assertTrue(Math.abs(s.place() - 750) <= 2, "" + s.place());
        assertEquals("table", ((JLabel) s.getTopComponent()).getText());
    }

    @Test
    void theKeyIsNewAndNamedForThePanel() {
        assertEquals("hirdman.radar.detailsDivider", DetailsSplit.KEY);
        assertNotEquals(RadarTab.NOTICE_SEEN, DetailsSplit.KEY);
    }

    @Test
    void aSavedPlaceComesBack() {
        DetailsSplit s = split(600, new ArrayList<>());
        assertTrue(Math.abs(s.place() - 600) <= 2, "" + s.place());
        assertTrue(Math.abs(split(1000, new ArrayList<>()).place() - 1000) <= 2, "the details folded away stay folded");
    }

    @Test
    void anOutOfRangeSavedPlaceIsTheDefault() {
        for (int bad : new int[] {-5, 0, 100, 1001, 99999}) {
            assertTrue(Math.abs(split(bad, new ArrayList<>()).place() - 750) <= 2, "" + bad);
        }
        DetailsSplit failing = new DetailsSplit(new JLabel(), new JLabel(), () -> {
            throw new IllegalStateException("Burp would not read it");
        }, v -> { });
        failing.setSize(800, 601);
        failing.doLayout();
        assertTrue(Math.abs(failing.place() - 750) <= 2);
    }

    @Test
    void theDividerPlaceIsKeptWhenTheMouseIsReleasedOnIt() {
        List<Integer> kept = new ArrayList<>();
        DetailsSplit s = split(null, kept);
        assertEquals(List.of(), kept, "applying the saved place saves nothing");
        Component divider = ((BasicSplitPaneUI) s.getUI()).getDivider();
        divider.dispatchEvent(new MouseEvent(divider, MouseEvent.MOUSE_PRESSED, 0, 0, 1, 1, 1, false));
        s.setDividerLocation(300);
        assertEquals(List.of(), kept, "nothing is written while the divider is dragged");
        release(s);
        assertEquals(1, kept.size());
        assertTrue(Math.abs(kept.get(0) - 1000 * 300 / (601 - s.getDividerSize())) <= 2, kept.toString());
    }

    @Test
    void aKeyboardMoveOrAFoldWithoutTheMouseIsKeptToo() {
        List<Integer> kept = new ArrayList<>();
        DetailsSplit s = split(null, kept);
        s.setDividerLocation(200);
        assertEquals(1, kept.size());
        s.setDividerLocation(s.getMaximumDividerLocation());
        assertEquals(2, kept.size());
        s.setSize(800, 400);
        s.doLayout();
        assertEquals(2, kept.size(), "a move the layout makes is not kept");
    }

    @Test
    void aFailingSaveDoesNotBreakTheSplit() {
        DetailsSplit s = new DetailsSplit(new JLabel(), new JLabel(), () -> null, v -> {
            throw new IllegalStateException("read-only project");
        });
        s.setSize(800, 601);
        s.doLayout();
        s.setDividerLocation(200);
        release(s);
        assertEquals(200, s.getDividerLocation());
    }
}
