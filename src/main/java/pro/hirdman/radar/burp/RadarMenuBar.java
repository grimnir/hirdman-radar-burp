package pro.hirdman.radar.burp;

import static pro.hirdman.radar.ui.PlainText.menuItem;
import static pro.hirdman.radar.ui.PlainText.plain;

import burp.api.montoya.core.Registration;
import burp.api.montoya.ui.UserInterface;
import javax.swing.JCheckBoxMenuItem;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import pro.hirdman.radar.config.ProjectSwitch;
import pro.hirdman.radar.ui.PlainText;

/** Hirdman Radar in Burp's menu bar: the main actions and the Private project switch, from any tool. */
public final class RadarMenuBar {

    static final String PRIVATE = "Private project";

    /** What the items do; all of them run on the EDT. */
    public record Actions(Runnable showTab, Runnable checkInScope, Runnable importJson, Runnable openSettings) {
    }

    private RadarMenuBar() {
    }

    /** Adds the menu to Burp's menu bar; the registration takes it away again at unload. */
    public static Registration register(UserInterface ui, Actions actions, ProjectSwitch projectSwitch) {
        JMenu menu = menu(actions, projectSwitch);
        ui.applyThemeToComponent(menu);
        return ui.menuBar().registerMenu(menu);
    }

    static JMenu menu(Actions actions, ProjectSwitch projectSwitch) {
        JMenu menu = PlainText.menu("Hirdman Radar");
        menu.add(item("Show Hirdman Radar tab", actions.showTab()));
        menu.add(item("Check in-scope hosts...", actions.checkInScope()));
        menu.add(item("Import JSON...", actions.importJson()));
        menu.add(item("Settings...", actions.openSettings()));
        menu.addSeparator();
        // The same switch as the box at the bottom of the tab: either one moves the other.
        JCheckBoxMenuItem off = plain(new JCheckBoxMenuItem(PRIVATE, projectSwitch.off()));
        off.addActionListener(e -> projectSwitch.set(off.isSelected()));
        projectSwitch.addListener(off::setSelected);
        menu.add(off);
        return menu;
    }

    private static JMenuItem item(String text, Runnable onClick) {
        JMenuItem item = menuItem(text);
        item.addActionListener(e -> onClick.run());
        return item;
    }
}
