package pro.hirdman.radar.ui;

import java.awt.Component;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.function.IntConsumer;
import java.util.function.Supplier;
import javax.swing.JSplitPane;
import javax.swing.plaf.basic.BasicSplitPaneUI;
import org.jspecify.annotations.Nullable;

/**
 * The results table over the details panel. The table takes most of the room (weight 0.75), both parts fold away with one
 * touch, and the divider's place is kept in the extension's preferences under {@link #KEY}, as thousandths of the height.
 */
final class DetailsSplit extends JSplitPane {

    /** A new key: the settings of earlier versions keep theirs. */
    static final String KEY = "hirdman.radar.detailsDivider";
    static final int DEFAULT = 750;
    /** The table keeps at least this much of the height when the divider is restored. */
    private static final int MIN = 150;
    private static final int MAX = 1000;

    private final IntConsumer save;
    private final int wanted;
    private boolean placed;
    private boolean dragging;
    private boolean laidOut;

    /** {@code load} gives the saved place, {@code save} keeps a new one; both may fail without the split minding. */
    DetailsSplit(Component top, Component bottom, Supplier<@Nullable Integer> load, IntConsumer save) {
        super(VERTICAL_SPLIT, top, bottom);
        this.save = save;
        this.wanted = restored(load);
        setResizeWeight(0.75);
        setOneTouchExpandable(true);
        setContinuousLayout(true);
        hookDivider();
        addPropertyChangeListener(DIVIDER_LOCATION_PROPERTY, e -> {
            if (!dragging && !laidOut) {
                keep();
            }
        });
    }

    private static int restored(Supplier<@Nullable Integer> load) {
        try {
            Integer v = load.get();
            return v == null || v < MIN || v > MAX ? DEFAULT : v;
        } catch (RuntimeException e) {
            return DEFAULT;
        }
    }

    @Override
    public void updateUI() {
        super.updateUI();
        if (save != null) {
            hookDivider();
        }
    }

    /**
     * The place is kept when the divider has moved and no drag is on: after a drag or a one-touch click (mouse released on the
     * divider) and after a keyboard move. Moves the layout makes itself are not kept.
     */
    private void hookDivider() {
        if (getUI() instanceof BasicSplitPaneUI ui) {
            ui.getDivider().addMouseListener(new MouseAdapter() {
                @Override
                public void mousePressed(MouseEvent e) {
                    dragging = true;
                }

                @Override
                public void mouseReleased(MouseEvent e) {
                    dragging = false;
                    keep();
                }
            });
        }
    }

    private void keep() {
        int room = getHeight() - getDividerSize();
        if (placed && room > 0) {
            int v = Math.max(0, Math.min(MAX, Math.round(1000f * getDividerLocation() / room)));
            try {
                save.accept(v);
            } catch (RuntimeException e) {
                // The place is a convenience.
            }
        }
    }

    /** The saved place, applied once the split has a size. */
    @Override
    public void doLayout() {
        if (!placed && getHeight() > getDividerSize()) {
            laidOut = true;
            placed = true;
            setDividerLocation(Math.round((getHeight() - getDividerSize()) * (wanted / 1000f)));
            laidOut = false;
        }
        laidOut = true;
        try {
            super.doLayout();
        } finally {
            laidOut = false;
        }
    }

    /** The divider as thousandths of the room, for tests. */
    int place() {
        int room = getHeight() - getDividerSize();
        return room <= 0 ? -1 : Math.round(1000f * getDividerLocation() / room);
    }
}
