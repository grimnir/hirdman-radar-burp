package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.ui.LoginView;

/**
 * The login page of the selected host in Burp's own request and response editors, read only. The page is the one Burp
 * already holds, found by the lookup that Organizer and Repeater use; nothing is sent to any host. A selection must stay for
 * {@link #DEBOUNCE_MILLIS} before the lookup starts on the background executor, and the answers, including "not found", are
 * kept for {@link #CACHE} hosts. Montoya stays behind {@link Editors}, so the rest is plain Swing.
 */
public final class LoginViewer implements LoginView {

    /** Hosts remembered, the least recently used going first. */
    static final int CACHE = 200;
    static final int DEBOUNCE_MILLIS = 300;
    /** What the response editor highlights. */
    static final String SEARCH = "password";
    static final String PICK = "Select a host to see its login page.";
    static final String NO_LOGIN = "No login page was seen for this host.";
    static final String LOOKING = "Looking for the login page in Burp's site map and proxy history...";
    static final String NOT_FOUND = "Burp holds no stored request and response for this login page. Nothing is sent to the host;"
            + " browse to the page through Burp, then press Look again.";
    static final String FAILED = "The login page could not be looked up. Press Look again to try once more.";
    private static final String MESSAGE_CARD = "message";
    private static final String PAGE_CARD = "page";

    /** Starts something after a quiet time; a new start replaces the one waiting. */
    interface Debounce {
        void restart(Runnable action);

        void stop();
    }

    /** The pair of editors, or what stands in for them. */
    interface Editors {
        Component component();

        /** Puts the stored request and its response in the editors. */
        void show(HttpRequestResponse item);
    }

    /** A Swing timer: it fires once, on the EDT, and holds no thread of its own. */
    static final class SwingDebounce implements Debounce {

        private final Timer timer;
        private Runnable action = () -> { };

        SwingDebounce(int millis) {
            timer = new Timer(millis, e -> action.run());
            timer.setRepeats(false);
        }

        @Override
        public void restart(Runnable next) {
            action = next;
            timer.restart();
        }

        @Override
        public void stop() {
            timer.stop();
            action = () -> { };
        }
    }

    final JButton lookAgain = new JButton("Look again");
    private final JLabel message = new JLabel("", SwingConstants.CENTER);
    private final CardLayout cards = new CardLayout();
    private final JPanel body = new JPanel(cards);
    private final JPanel panel = new JPanel(new BorderLayout(0, 4));
    private final Editors editors;
    private final Function<Collection<HostResult>, Map<String, HttpRequestResponse>> find;
    private final Debounce debounce;
    private final Executor edt;
    /** Only the EDT touches these. Answers are kept by host and login path; an empty Optional is none found. */
    private final Map<String, Optional<HttpRequestResponse>> cache;
    private @Nullable String key;
    private @Nullable HostResult row;
    private Executor lastBackground = Runnable::run;
    private @Nullable HttpRequestResponse shown;
    private @Nullable String shownMessage = PICK;
    /** Counts the selections; an answer for an older one is dropped. */
    private int generation;
    private volatile boolean closed;

    /** Makes the editors, so call it on the EDT. */
    public LoginViewer(MontoyaApi api, BooleanSupplier unloading) {
        this(montoya(api), new LoginLookup(api, unloading)::find, new SwingDebounce(DEBOUNCE_MILLIS), SwingUtilities::invokeLater, CACHE);
    }

    LoginViewer(Editors editors, Function<Collection<HostResult>, Map<String, HttpRequestResponse>> find, Debounce debounce,
            Executor edt, int cacheSize) {
        this.editors = editors;
        this.find = find;
        this.debounce = debounce;
        this.edt = edt;
        this.cache = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Optional<HttpRequestResponse>> eldest) {
                return size() > cacheSize;
            }
        };
        message.putClientProperty("html.disable", Boolean.TRUE);
        body.add(message, MESSAGE_CARD);
        body.add(editors.component(), PAGE_CARD);
        lookAgain.setToolTipText("Forget what was found for this host and look in Burp again. Nothing is sent to the host.");
        lookAgain.addActionListener(e -> again());
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        bar.add(lookAgain);
        panel.add(bar, BorderLayout.NORTH);
        panel.add(body, BorderLayout.CENTER);
        showMessage(PICK);
    }

    /** The pair of read-only editors of Burp; the response searches for {@link #SEARCH}. */
    static Editors montoya(MontoyaApi api) {
        UserInterface ui = api.userInterface();
        HttpRequestEditor request = ui.createHttpRequestEditor(EditorOptions.READ_ONLY);
        HttpResponseEditor response = ui.createHttpResponseEditor(EditorOptions.READ_ONLY);
        JSplitPane pair = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, part(request.uiComponent()), part(response.uiComponent()));
        pair.setResizeWeight(0.5);
        pair.setContinuousLayout(true);
        return new Editors() {
            @Override
            public Component component() {
                return pair;
            }

            @Override
            public void show(HttpRequestResponse item) {
                request.setRequest(item.request());
                if (item.hasResponse()) {
                    response.setResponse(item.response());
                    response.setSearchExpression(SEARCH);
                }
            }
        };
    }

    private static Component part(@Nullable Component editor) {
        return editor == null ? new JPanel() : editor;
    }

    @Override
    public Component component() {
        return panel;
    }

    /** Only the one selected row with a login page is looked up; the same row again changes nothing. */
    @Override
    public void show(@Nullable HostResult selected, Executor background) {
        if (closed) {
            return;
        }
        lastBackground = background;
        if (selected == null || selected.login() == null) {
            debounce.stop();
            generation++;
            key = null;
            row = null;
            showMessage(selected == null ? PICK : NO_LOGIN);
            return;
        }
        String k = LoginLookup.key(selected) + " " + selected.login().path();
        if (k.equals(key)) {
            return;
        }
        key = k;
        row = selected;
        int mine = ++generation;
        Optional<HttpRequestResponse> hit = cache.get(k);
        if (hit != null) {
            debounce.stop();
            display(hit);
            return;
        }
        showMessage(LOOKING);
        debounce.restart(() -> background.execute(() -> look(selected, k, mine)));
    }

    /** On the worker: the one Burp walk for this host; the answer goes to the EDT. */
    private void look(HostResult selected, String k, int mine) {
        Optional<HttpRequestResponse> found;
        try {
            found = Optional.ofNullable(find.apply(List.of(selected)).get(LoginLookup.key(selected)));
        } catch (RuntimeException e) {
            edt.execute(() -> {
                if (!closed && mine == generation) {
                    // The key stays, so a refresh of the table does not ask again; Look again does.
                    showMessage(FAILED);
                }
            });
            return;
        }
        edt.execute(() -> {
            if (!closed && mine == generation) {
                cache.put(k, found);
                display(found);
            }
        });
    }

    private void display(Optional<HttpRequestResponse> found) {
        if (found.isEmpty()) {
            showMessage(NOT_FOUND);
            return;
        }
        shown = found.get();
        shownMessage = null;
        editors.show(found.get());
        cards.show(body, PAGE_CARD);
    }

    private void showMessage(String text) {
        shown = null;
        shownMessage = text;
        message.setText(text);
        cards.show(body, MESSAGE_CARD);
    }

    /** Forgets the answer for the host on screen and looks again. */
    private void again() {
        HostResult current = row;
        String k = key;
        if (closed || current == null || k == null) {
            return;
        }
        cache.remove(k);
        key = null;
        show(current, lastBackground);
    }

    /** Unload: the cache and the waiting lookup go, and an answer still on its way is ignored. */
    @Override
    public void close() {
        closed = true;
        debounce.stop();
        // The state is the EDT's; unload does not wait for it.
        edt.execute(() -> {
            generation++;
            cache.clear();
            shown = null;
        });
    }

    /** Enter in the table: the keyboard goes to the button, the one control of this tab that is not an editor. */
    @Override
    public void focus() {
        lookAgain.requestFocusInWindow();
    }

    /** The stored item on show, or null. */
    @Nullable HttpRequestResponse shown() {
        return shown;
    }

    /** The line shown instead of the editors, or null while they show a page. */
    @Nullable String message() {
        return shownMessage;
    }

    int cached() {
        return cache.size();
    }
}
