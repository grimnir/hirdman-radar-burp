package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import org.junit.jupiter.api.Test;

class SingleCopyTest {

    static final String WARNING = "Another copy of Hirdman Radar is loaded (/opt/burp/first.jar). "
            + "Unload one in Extensions > Installed.";

    final Map<Object, Object> properties = new HashMap<>();

    SingleCopy copy(String token, String file) {
        return new SingleCopy(properties, "project-1", file, token);
    }

    @Test
    void theFirstCopyClaimsTheProjectAndGivesItBackOnUnload() {
        SingleCopy first = copy("t1", "/opt/burp/first.jar");
        assertNull(first.check(() -> false));
        assertEquals("t1 /opt/burp/first.jar", properties.get("pro.hirdman.radar.project-1"));
        first.release();
        assertTrue(properties.isEmpty());
    }

    @Test
    void theSecondCopyNamesTheFirstAndLeavesItsClaim() {
        SingleCopy first = copy("t1", "/opt/burp/first.jar");
        first.check(() -> false);
        SingleCopy second = copy("t2", "/opt/burp/second.jar");
        assertEquals(WARNING, second.check(() -> false));
        second.release();
        assertEquals("t1 /opt/burp/first.jar", properties.get("pro.hirdman.radar.project-1"));
        // The first copy unloaded: a copy loaded now runs alone.
        first.release();
        assertNull(copy("t3", "/opt/burp/second.jar").check(() -> false));
    }

    @Test
    void anOlderCopyIsFoundByItsTabAndHasNoFileName() {
        SingleCopy copy = copy("t1", "/opt/burp/new.jar");
        assertEquals("Another copy of Hirdman Radar is loaded. Unload one in Extensions > Installed.", copy.check(() -> true));
        // It does not run as the copy of the project.
        assertTrue(properties.isEmpty());
    }

    @Test
    void aCopyWithoutAFileNameIsNamedWithoutOne() {
        new SingleCopy(properties, "project-1", null, "t1").check(() -> false);
        assertEquals("Another copy of Hirdman Radar is loaded. Unload one in Extensions > Installed.",
                copy("t2", "/opt/burp/second.jar").check(() -> false));
    }

    @Test
    void anotherProjectInTheSameBurpIsNotAnotherCopy() {
        copy("t1", "/opt/burp/first.jar").check(() -> false);
        assertNull(new SingleCopy(properties, "project-2", "/opt/burp/first.jar", "t2").check(() -> false));
    }

    @Test
    void withoutAProjectIdOnlyTheTabsCount() {
        SingleCopy copy = new SingleCopy(properties, null, "/opt/burp/first.jar", "t1");
        assertNull(copy.check(() -> false));
        assertTrue(properties.isEmpty());
        copy.release();
    }

    @Test
    void theTabOfAnotherCopyIsFoundInBurpsWindow() {
        JPanel window = new JPanel();
        JTabbedPane tabs = new JTabbedPane();
        window.add(new JPanel());
        JPanel inner = new JPanel();
        inner.add(tabs);
        window.add(inner);
        tabs.addTab("Proxy", new JPanel());
        assertFalse(SingleCopy.otherTab(window, null));
        JPanel ours = new JPanel();
        JPanel wrapper = new JPanel();
        wrapper.add(ours);
        tabs.addTab("Hirdman Radar", wrapper);
        assertFalse(SingleCopy.otherTab(window, ours), "the tab of this copy");
        assertTrue(SingleCopy.otherTab(window, null));
        tabs.addTab("Hirdman Radar", new JPanel());
        assertTrue(SingleCopy.otherTab(window, ours));
    }

    @Test
    void aTabNamedByItsTabComponentCounts() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab(null, new JPanel());
        JPanel title = new JPanel();
        title.add(new JLabel("Hirdman Radar"));
        tabs.setTabComponentAt(0, title);
        assertTrue(SingleCopy.otherTab(tabs, null));
        assertFalse(SingleCopy.otherTab(null, null), "no window");
    }
}
