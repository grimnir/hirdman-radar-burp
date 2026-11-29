package pro.hirdman.radar.ui;

import java.awt.Font;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.time.Instant;
import java.util.List;
import java.util.function.Supplier;
import javax.swing.AbstractAction;
import javax.swing.JComponent;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.HostResult;

/** The panel under the results table: a "Details" tab with the selected host as copyable plain text, and the login page tab. */
final class DetailsPane {

    static final String NONE = "Select a host to see its details.";
    static final String DETAILS = "Details";
    static final String LOGIN = "Login page";

    final JTabbedPane tabs = new JTabbedPane();
    final JTextArea text = new JTextArea();
    /** How often the panel was asked to take the keyboard focus; tests read it. */
    int focusRequests;
    private String host = "";
    /** The time the shown text was written for. */
    private Instant shownAt = Instant.EPOCH;
    private final LoginView login;
    private final Supplier<Instant> clock;

    /** {@code toTable} gives the focus back to the table; Escape in the text does that. */
    DetailsPane(LoginView login, Runnable toTable) {
        this(login, toTable, Instant::now);
    }

    DetailsPane(LoginView login, Runnable toTable, Supplier<Instant> clock) {
        this.login = login;
        this.clock = clock;
        text.setEditable(false);
        text.setLineWrap(true);
        text.setWrapStyleWord(true);
        text.setFont(new Font(Font.MONOSPACED, Font.PLAIN, text.getFont().getSize()));
        text.setText(NONE);
        text.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "radar.toTable");
        AbstractAction back = new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                toTable.run();
            }
        };
        text.getActionMap().put("radar.toTable", back);
        // From the login page tab too.
        tabs.getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT).put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                "radar.toTable");
        tabs.getActionMap().put("radar.toTable", back);
        tabs.addTab(DETAILS, new JScrollPane(text));
        tabs.addTab(LOGIN, login.component());
    }

    /** The selected rows: one host shows its details, anything else says what to do. */
    void show(List<HostResult> rows) {
        if (rows.size() != 1) {
            host = "";
            set(rows.isEmpty() ? NONE : StatusText.count(rows.size(), "host") + " selected. Select one host to see its details.");
            return;
        }
        HostResult r = rows.get(0);
        boolean same = r.host().equals(host);
        // "Checked 5 min ago" changes with the clock alone: a row that did not change keeps its text and the selection in it.
        if (same && DetailsText.of(r, shownAt).equals(text.getText())) {
            return;
        }
        host = r.host();
        shownAt = clock.get();
        set(DetailsText.of(r, shownAt));
        if (!same) {
            text.setCaretPosition(0);
        }
    }

    /** Text from the server is put in only as text: this area never renders HTML. */
    private void set(String shown) {
        if (!shown.equals(text.getText())) {
            int caret = Math.min(text.getCaretPosition(), shown.length());
            text.setText(shown);
            text.setCaretPosition(caret);
        }
    }

    /** Enter in the table: the keyboard goes to the tab on show. */
    void focus() {
        focusRequests++;
        if (loginTabShown()) {
            login.focus();
        } else {
            text.requestFocusInWindow();
        }
    }

    boolean loginTabShown() {
        return tabs.getSelectedIndex() == 1;
    }
}
