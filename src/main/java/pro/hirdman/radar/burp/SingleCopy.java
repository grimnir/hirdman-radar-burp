package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import java.awt.Component;
import java.awt.Container;
import java.util.Map;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import javax.swing.JLabel;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.ui.Edt;

/**
 * Notices a second copy of the plugin in the same project, such as a jar from GitHub next to the BApp Store version: both
 * would spend the hourly limit on traffic checks and create the same issues. Copies from 0.3 on claim the project in a
 * system property that names their file; older ones are found by their tab in Burp's window. Checked once, at load.
 */
public final class SingleCopy {

    static final String TAB = "Hirdman Radar";
    static final String KEY = "pro.hirdman.radar.";

    private final Map<Object, Object> properties;
    private final @Nullable String key;
    private final String mine;

    /** {@code projectId} null: the project is unknown, so only the tabs tell. */
    SingleCopy(Map<Object, Object> properties, @Nullable String projectId, @Nullable String filename, String token) {
        this.properties = properties;
        this.key = projectId == null || projectId.isBlank() ? null : KEY + projectId;
        // Without a file name the warning of another copy names none.
        this.mine = token + " " + (filename == null ? "" : filename);
    }

    public static SingleCopy of(MontoyaApi api) {
        return new SingleCopy(System.getProperties(), quietly(() -> api.project().id()),
                quietly(() -> api.extension().filename()), UUID.randomUUID().toString());
    }

    /**
     * At load: the warning when another copy runs in this project, else null and the project is claimed for this copy.
     * {@code window} gives Burp's main window, whose tabs are read on the EDT.
     */
    public @Nullable String check(Supplier<@Nullable Component> window) {
        return check(() -> Edt.call(() -> otherTab(window.get(), null)));
    }

    @Nullable String check(BooleanSupplier otherTab) {
        if (key != null) {
            Object held = properties.putIfAbsent(key, mine);
            if (held != null && !held.equals(mine)) {
                String value = String.valueOf(held);
                int space = value.indexOf(' ');
                return warning(space < 0 ? null : value.substring(space + 1));
            }
        }
        if (otherTab.getAsBoolean()) {
            // An older copy runs the project; this one does not claim it.
            release();
            return warning(null);
        }
        return null;
    }

    /** Unload: gives the project back, if this copy holds it. */
    public void release() {
        if (key != null) {
            properties.remove(key, mine);
        }
    }

    static String warning(@Nullable String file) {
        return "Another copy of Hirdman Radar is loaded" + (file == null || file.isBlank() ? "" : " (" + file + ")")
                + ". Unload one in Extensions > Installed.";
    }

    /** Whether a tab of Burp's window named Hirdman Radar holds something else than {@code ours}; on the EDT. */
    static boolean otherTab(@Nullable Component root, @Nullable Component ours) {
        if (root instanceof JTabbedPane tabs) {
            for (int i = 0; i < tabs.getTabCount(); i++) {
                Component c = tabs.getComponentAt(i);
                if (named(tabs, i) && (ours == null || c == null || !SwingUtilities.isDescendingFrom(ours, c))) {
                    return true;
                }
            }
        }
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                if (otherTab(child, ours)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean named(JTabbedPane tabs, int i) {
        return TAB.equals(tabs.getTitleAt(i)) || hasLabel(tabs.getTabComponentAt(i));
    }

    private static boolean hasLabel(@Nullable Component c) {
        if (c instanceof JLabel l && TAB.equals(l.getText())) {
            return true;
        }
        if (c instanceof Container parent) {
            for (Component child : parent.getComponents()) {
                if (hasLabel(child)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static @Nullable String quietly(Supplier<@Nullable String> read) {
        try {
            return read.get();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
