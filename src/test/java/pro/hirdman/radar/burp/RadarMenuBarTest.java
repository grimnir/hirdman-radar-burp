package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.core.Registration;
import burp.api.montoya.persistence.PersistedObject;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.menu.MenuBar;
import java.awt.Component;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.swing.JCheckBoxMenuItem;
import javax.swing.JMenu;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.config.ProjectSwitch;

class RadarMenuBarTest {

    final Map<String, Boolean> saved = new HashMap<>();
    final ProjectSwitch projectSwitch = new ProjectSwitch(fake(PersistedObject.class, (m, a) -> switch (m) {
        case "getBoolean" -> saved.get((String) a[0]);
        case "setBoolean" -> {
            saved.put((String) a[0], (Boolean) a[1]);
            yield null;
        }
        default -> Fakes.DEFAULT;
    }));
    final List<String> ran = new ArrayList<>();
    final RadarMenuBar.Actions actions = new RadarMenuBar.Actions(() -> ran.add("tab"), () -> ran.add("scope"),
            () -> ran.add("import"), () -> ran.add("settings"));

    JMenu menu() {
        return RadarMenuBar.menu(actions, projectSwitch);
    }

    @Test
    void theMenuHoldsTheMainActionsAndThePrivateProjectSwitch() {
        JMenu m = menu();
        assertEquals("Hirdman Radar", m.getText());
        assertEquals(List.of("Show Hirdman Radar tab", "Check in-scope hosts...", "Import JSON...", "Settings...", "-",
                "Private project"), RadarMenuTest.texts(m));
        RadarMenuTest.assertHtmlDisabled(m);
        for (String item : List.of("Show Hirdman Radar tab", "Check in-scope hosts...", "Import JSON...", "Settings...")) {
            RadarMenuTest.find(m, item).doClick(0);
        }
        assertEquals(List.of("tab", "scope", "import", "settings"), ran);
    }

    @Test
    void thePrivateProjectItemIsBoundBothWaysToTheSwitch() {
        projectSwitch.set(true);
        JCheckBoxMenuItem item = (JCheckBoxMenuItem) RadarMenuTest.find(menu(), "Private project");
        assertTrue(item.isSelected(), "starts as the project has it");
        item.doClick(0);
        assertFalse(projectSwitch.off());
        assertEquals(Map.of("hirdman.radar.off", false), saved);
        // Ticked in the tab: the menu follows.
        projectSwitch.set(true);
        assertTrue(item.isSelected());
    }

    @Test
    void registeringThemesTheMenuAndHandsBackItsRegistration() {
        List<Component> themed = new ArrayList<>();
        List<JMenu> menus = new ArrayList<>();
        Registration registration = fake(Registration.class, Map.of());
        MenuBar bar = fake(MenuBar.class, (m, a) -> {
            menus.add((JMenu) a[0]);
            return registration;
        });
        UserInterface ui = fake(UserInterface.class, (m, a) -> switch (m) {
            case "menuBar" -> bar;
            case "applyThemeToComponent" -> {
                themed.add((Component) a[0]);
                yield null;
            }
            default -> Fakes.DEFAULT;
        });
        assertSame(registration, RadarMenuBar.register(ui, actions, projectSwitch));
        assertEquals(1, menus.size());
        assertEquals(List.<Component>of(menus.get(0)), themed);
        assertEquals("Show Hirdman Radar tab", menus.get(0).getItem(0).getText());
    }
}
