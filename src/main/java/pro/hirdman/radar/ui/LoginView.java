package pro.hirdman.radar.ui;

import java.awt.Component;
import java.util.concurrent.Executor;
import javax.swing.JLabel;
import javax.swing.SwingConstants;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;

/**
 * The "Login page" tab under the results table: it shows the request and response Burp already holds for the selected host's
 * login page. Burp's editors live behind this interface, so the tab can be tested without Burp.
 */
public interface LoginView {

    /** What fills the tab. */
    Component component();

    /**
     * The one row now selected, or null for none or several; on the EDT. The view may look the page up later on {@code
     * background}, and shows the answer on the EDT. It sends nothing.
     */
    void show(@Nullable HostResult row, Executor background);

    /** Moves the keyboard into the tab. */
    default void focus() {
        component().requestFocusInWindow();
    }

    /** Unload: forgets what it found and ignores any answer still on its way. */
    void close();

    /** A tab that says the viewer is not there. */
    static LoginView none() {
        JLabel label = new JLabel("The login page viewer is not available.", SwingConstants.CENTER);
        return new LoginView() {
            @Override
            public Component component() {
                return label;
            }

            @Override
            public void show(@Nullable HostResult row, Executor background) {
            }

            @Override
            public void close() {
            }
        };
    }
}
