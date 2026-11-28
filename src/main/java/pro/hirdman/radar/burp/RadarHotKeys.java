package pro.hirdman.radar.burp;

import burp.api.montoya.core.Registration;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.hotkey.HotKey;
import burp.api.montoya.ui.hotkey.HotKeyContext;
import burp.api.montoya.ui.hotkey.HotKeyEvent;
import burp.api.montoya.ui.hotkey.HotKeyHandler;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executor;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import pro.hirdman.radar.menu.MenuModel;
import pro.hirdman.radar.menu.ParentDomains;

/**
 * Named hotkeys on the selected requests, which Burp also lists in its command palette (Ctrl+K). They take the menu's
 * path: the same hosts, the question before many of them, the Private project rule; nothing is sent while reading them.
 */
public final class RadarHotKeys {

    static final String CHECK = "Hirdman Radar: Check selected hosts for leaks";
    static final String SHOW = "Hirdman Radar: Show in Hirdman Radar tab";
    static final String FIND = "Hirdman Radar: Find and check domain of selected host";
    /** Rare combinations in the format of Burp's settings; a taken one is reported by Burp and stays in the palette. */
    static final Map<String, String> KEYS = Map.of(CHECK, "Ctrl+Alt+Shift+R", SHOW, "Ctrl+Alt+Shift+T", FIND, "Ctrl+Alt+Shift+D");
    static final String PRIVATE = "Private project: nothing is sent to the radar server.";

    private final RadarMenu menu;
    private final Consumer<String> tell;
    private final Executor edt;

    /** {@code tell} shows why nothing was sent; {@code edt} runs the action, which may open a dialog, on the EDT. */
    RadarHotKeys(RadarMenu menu, Consumer<String> tell, Executor edt) {
        this.menu = menu;
        this.tell = tell;
        this.edt = edt;
    }

    /**
     * Registers the three commands in every table and editor that has selected requests; unload deregisters them. A
     * combination Burp refuses is logged and the rest still work.
     */
    public static List<Registration> register(UserInterface ui, RadarMenu menu, Supplier<Component> dialogParent,
            BiConsumer<String, Throwable> error) {
        RadarHotKeys keys = new RadarHotKeys(menu, text -> JOptionPane.showMessageDialog(dialogParent.get(), text,
                "Hirdman Radar", JOptionPane.INFORMATION_MESSAGE), RadarHotKeys::onEdt);
        return keys.register(ui, HotKey::hotKey, error);
    }

    List<Registration> register(UserInterface ui, BiFunction<String, String, HotKey> hotKey,
            BiConsumer<String, Throwable> error) {
        List<Registration> out = new ArrayList<>();
        for (String command : List.of(CHECK, SHOW, FIND)) {
            String keys = KEYS.get(command);
            HotKey key = hotKey.apply(command, keys);
            for (HotKeyContext context : HotKeyContext.values()) {
                try {
                    out.add(ui.registerHotKeyHandler(context, key, handler(command)));
                } catch (RuntimeException e) {
                    error.accept("Hirdman Radar: Burp did not take the hotkey " + keys + " of \"" + command + "\"", e);
                }
            }
        }
        return out;
    }

    HotKeyHandler handler(String command) {
        return switch (command) {
            case CHECK -> e -> act(e, menu::check);
            case SHOW -> e -> {
                List<String> raw = RadarMenu.hosts(e.selectedRequestResponses(), e.messageEditorRequestResponse());
                if (!raw.isEmpty()) {
                    edt.execute(() -> menu.show(raw));
                }
            };
            case FIND -> e -> act(e, hosts -> menu.findAndCheck(ParentDomains.base(hosts.get(0))));
            default -> throw new IllegalArgumentException(command);
        };
    }

    /** The hosts are read here, on Burp's thread; the action, refused in a private project, runs on the EDT. */
    private void act(HotKeyEvent e, Consumer<List<String>> action) {
        List<String> hosts = MenuModel.of(RadarMenu.hosts(e.selectedRequestResponses(), e.messageEditorRequestResponse()))
                .checkHosts();
        if (hosts.isEmpty()) {
            return;
        }
        edt.execute(() -> {
            if (menu.offForProject()) {
                tell.accept(PRIVATE);
            } else {
                action.accept(hosts);
            }
        });
    }

    private static void onEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) {
            r.run();
        } else {
            SwingUtilities.invokeLater(r);
        }
    }
}
