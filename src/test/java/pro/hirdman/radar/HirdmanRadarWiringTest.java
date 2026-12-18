package pro.hirdman.radar;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Registration;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.settings.SettingsPanelBuilder;
import burp.api.montoya.ui.settings.SettingsPanelSetting;
import burp.api.montoya.ui.settings.SettingsPanelWithData;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestAction;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import java.awt.Component;
import java.awt.Container;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import javax.swing.AbstractButton;
import javax.swing.JCheckBox;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.burp.Fakes;

/** Smoke test of initialize on a fake Burp: what gets registered in each edition, and that unload stops it all. */
class HirdmanRadarWiringTest {

    /** "Interface.method" of every call into Burp. */
    final List<String> calls = new CopyOnWriteArrayList<>();
    final List<Object[]> registrations = new CopyOnWriteArrayList<>();
    final List<String> settings = new CopyOnWriteArrayList<>();
    final List<String> errors = new CopyOnWriteArrayList<>();
    ExtensionUnloadingHandler unload;
    /** The thread that listed the saved keys: the load of saved results. */
    volatile String keysThread;
    BurpSuiteEdition edition;
    MontoyaObjectFactory burpFactory = ObjectFactoryLocator.FACTORY;
    /** Answers for single calls, by "Interface.method"; the rest get the empty defaults. */
    final Map<String, Function<Object[], Object>> answers = new ConcurrentHashMap<>();

    @AfterEach
    void unloadAndRestore() {
        if (unload != null) {
            unload.extensionUnloaded();
        }
        ObjectFactoryLocator.FACTORY = burpFactory;
    }

    /** A Montoya interface answering every call with an empty value or another such fake, and recording the call. */
    @SuppressWarnings("unchecked")
    <T> T burp(Class<T> type) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (p, m, args) -> {
            switch (m.getName()) {
                case "equals" -> {
                    return p == args[0];
                }
                case "hashCode" -> {
                    return System.identityHashCode(p);
                }
                case "toString" -> {
                    return type.getSimpleName();
                }
                default -> {
                }
            }
            String call = type.getSimpleName() + "." + m.getName();
            calls.add(call);
            if (call.equals("PersistedObject.stringKeys")) {
                keysThread = Thread.currentThread().getName();
            }
            if (m.getName().startsWith("register")) {
                registrations.add(new Object[] {call, args});
                if (args[0] instanceof ExtensionUnloadingHandler h) {
                    unload = h;
                }
            }
            if (call.equals("Logging.logToError")) {
                errors.add(String.valueOf(args[0]));
            }
            if (call.equals("Logging.raiseErrorEvent")) {
                errorEvents.add(String.valueOf(args[0]));
            }
            Function<Object[], Object> given = answers.get(call);
            if (given != null) {
                return given.apply(args);
            }
            return answer(m);
        });
    }

    private Object answer(Method m) {
        Class<?> r = m.getReturnType();
        if (r == BurpSuiteEdition.class) {
            return edition;
        }
        if (r == void.class || r == String.class || r.isEnum() || r.isArray()) {
            return null;
        }
        if (r == boolean.class) {
            return false;
        }
        if (r == long.class) {
            return 0L;
        }
        if (r == int.class || r == short.class || r == byte.class) {
            return 0;
        }
        if (r == Optional.class) {
            return Optional.empty();
        }
        if (r == List.class) {
            return List.of();
        }
        if (r == Set.class) {
            return Set.of();
        }
        if (r.isInterface() && r.getName().startsWith("burp.api.montoya")) {
            return burp(r);
        }
        return null;
    }

    /** Burp's settings factories, faked as RadarSettingsTest does; the panel answers empty values. */
    void fakeSettingsFactory() {
        SettingsPanelWithData panel = Fakes.fake(SettingsPanelWithData.class, (m, a) -> switch (m) {
            case "getString" -> "https://radar.example.com";
            case "getBoolean" -> false;
            case "getInteger" -> 3;
            default -> Fakes.DEFAULT;
        });
        AtomicReference<SettingsPanelBuilder> builder = new AtomicReference<>();
        builder.set(Fakes.fake(SettingsPanelBuilder.class, (m, a) -> m.equals("build") ? panel : builder.get()));
        ObjectFactoryLocator.FACTORY = (MontoyaObjectFactory) Proxy.newProxyInstance(MontoyaObjectFactory.class.getClassLoader(),
                new Class<?>[] {MontoyaObjectFactory.class}, (p, m, a) -> {
                    if (m.getName().equals("settingsPanel")) {
                        return builder.get();
                    }
                    if (m.getReturnType() == SettingsPanelSetting.class) {
                        // A description comes first: (description, name, default).
                        settings.add((String) a[a.length == (m.getName().equals("listSetting") ? 4 : 3) ? 1 : 0]);
                        return Fakes.fake(SettingsPanelSetting.class, Map.of());
                    }
                    if (m.getName().equals("requestResult") && a.length == 4 && a[0] == RequestAction.DROP) {
                        return dropped;
                    }
                    // Requests, request options, hotkeys: plain fakes.
                    return burp(m.getReturnType());
                });
    }

    /** Every request to the server waits until its thread is interrupted, as an interruptible transport would. */
    void requestsHangUntilInterrupted() {
        answers.put("Http.sendRequest", a -> {
            requests.add(Thread.currentThread().getName());
            try {
                Thread.sleep(Duration.ofMinutes(1));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("interrupted");
            }
            return null;
        });
    }

    /** The threads asking the server, by name. */
    final List<String> requests = new CopyOnWriteArrayList<>();

    void start(BurpSuiteEdition e) {
        edition = e;
        fakeSettingsFactory();
        new HirdmanRadar().initialize(burp(MontoyaApi.class));
    }

    List<String> registered() {
        return registrations.stream().map(r -> (String) r[0]).toList();
    }

    long count(String call) {
        return registered().stream().filter(call::equals).count();
    }

    static final List<String> EVERY_EDITION = List.of(
            "UserInterface.registerSuiteTab",
            "UserInterface.registerContextMenuItemsProvider",
            "UserInterface.registerHttpRequestEditorProvider",
            "UserInterface.registerSettingsPanel",
            "MenuBar.registerMenu",
            "Http.registerHttpHandler",
            "Proxy.registerResponseHandler",
            "Extension.registerUnloadingHandler");

    @Test
    void professionalRegistersEveryPartAndThePassiveCheck() {
        start(BurpSuiteEdition.PROFESSIONAL);
        assertTrue(registered().containsAll(EVERY_EDITION), registered().toString());
        assertEquals(2, count("Scope.registerScopeChangeHandler"), "the tab's and the automatic issues'");
        assertEquals(1, count("Scanner.registerAuditIssueHandler"), "the Burp issues column");
        // The issues once per host; the subdomain search once per request, scheduled by Burp's scanner.
        Map<String, Object> checks = new HashMap<>();
        registrations.stream().filter(r -> r[0].equals("Scanner.registerPassiveScanCheck"))
                .forEach(r -> checks.put(((PassiveScanCheck) ((Object[]) r[1])[0]).checkName(), ((Object[]) r[1])[1]));
        assertEquals(Map.of("Hirdman Radar: leaked records", ScanCheckType.PER_HOST,
                "Hirdman Radar: subdomains in responses", ScanCheckType.PER_REQUEST), checks);
        assertEquals(3, count("Intruder.registerPayloadGeneratorProvider"));
        assertTrue(settings.contains("Create issues automatically"));
        assertEquals(List.of(), errors);
    }

    @Test
    void communityLeavesOutTheScannerAndIssues() {
        start(BurpSuiteEdition.COMMUNITY_EDITION);
        assertTrue(registered().containsAll(EVERY_EDITION), registered().toString());
        assertEquals(1, count("Scope.registerScopeChangeHandler"), "only the tab's");
        assertEquals(3, count("Intruder.registerPayloadGeneratorProvider"));
        assertFalse(calls.stream().anyMatch(c -> c.startsWith("Scanner.") || c.equals("MontoyaApi.scanner")), calls.toString());
        assertFalse(settings.contains("Create issues automatically"));
        assertEquals(List.of(), errors);
    }

    @Test
    void theLoginPageViewerMakesBurpsReadOnlyEditorsOnceInEveryEdition() {
        start(BurpSuiteEdition.COMMUNITY_EDITION);
        assertEquals(1, calls.stream().filter("UserInterface.createHttpRequestEditor"::equals).count());
        assertEquals(1, calls.stream().filter("UserInterface.createHttpResponseEditor"::equals).count());
        assertEquals(List.of(), errors);
    }

    @Test
    void unloadStopsWhatInitializeStarted() {
        start(BurpSuiteEdition.PROFESSIONAL);
        unload.extensionUnloaded();
        unload = null;
        // A failing step would log "unload step failed".
        assertEquals(List.of(), errors);
    }

    @Test
    void savedResultsLoadOnTheirOwnThreadWhichEndsByUnload() throws Exception {
        start(BurpSuiteEdition.PROFESSIONAL);
        waitFor(() -> keysThread != null);
        assertEquals("hirdman-radar-load", keysThread, "initialize does not wait for the saved results");
        unload.extensionUnloaded();
        unload = null;
        assertFalse(Thread.getAllStackTraces().keySet().stream().anyMatch(t -> t.getName().equals("hirdman-radar-load")));
        assertEquals(List.of(), errors);
    }

    /** How long a precondition may take on a slow runner; a met one costs nothing. */
    static final Duration PRECONDITION_WAIT = Duration.ofSeconds(30);

    /** Waits until {@code condition} holds or {@link #PRECONDITION_WAIT} is over; the asserts that follow tell which. */
    static void waitFor(BooleanSupplier condition) throws InterruptedException {
        long end = System.nanoTime() + PRECONDITION_WAIT.toNanos();
        while (!condition.getAsBoolean() && System.nanoTime() - end < 0) {
            Thread.sleep(10);
        }
    }

    /** Live threads started since {@code before}, by name. */
    static List<String> startedSince(Set<Thread> before) {
        return Thread.getAllStackTraces().keySet().stream().filter(t -> !before.contains(t) && t.isAlive())
                .map(Thread::getName).toList();
    }

    @Test
    void oneSchedulerThreadServesEveryTimerAndEndsWithUnload() throws Exception {
        Set<Thread> before = Set.copyOf(Thread.getAllStackTraces().keySet());
        start(BurpSuiteEdition.PROFESSIONAL);
        // The traffic check starts once the saved results are in.
        waitFor(() -> keysThread != null && !startedSince(before).contains("hirdman-radar-load"));
        List<String> started = startedSince(before);
        assertTrue(started.contains("hirdman-radar-scheduler"), started.toString());
        for (String gone : List.of("hirdman-radar-traffic", "hirdman-radar-save", "hirdman-radar-timer")) {
            assertFalse(started.contains(gone), started.toString());
        }
        unload.extensionUnloaded();
        unload = null;
        for (int i = 0; i < 200 && startedSince(before).contains("hirdman-radar-scheduler"); i++) {
            Thread.sleep(10);
        }
        assertFalse(startedSince(before).contains("hirdman-radar-scheduler"), "unload stops the scheduler");
        assertEquals(List.of(), errors);
    }

    /** Live threads of the plugin started since {@code before}. */
    static List<Thread> pluginThreads(Set<Thread> before) {
        return Thread.getAllStackTraces().keySet().stream().filter(t -> !before.contains(t) && t.isAlive()
                && t.getName().startsWith("hirdman-radar-")).toList();
    }

    static <T extends Component> T find(Component root, Class<T> type, String text) {
        if (type.isInstance(root) && root instanceof AbstractButton b && b.getText().equals(text)) {
            return type.cast(root);
        }
        if (root instanceof JMenu menu) {
            for (Component c : menu.getMenuComponents()) {
                T found = findOrNull(c, type, text);
                if (found != null) {
                    return found;
                }
            }
        }
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                T found = findOrNull(child, type, text);
                if (found != null) {
                    return found;
                }
            }
        }
        throw new AssertionError("no " + type.getSimpleName() + " " + text);
    }

    static <T extends Component> T findOrNull(Component root, Class<T> type, String text) {
        try {
            return find(root, type, text);
        } catch (AssertionError e) {
            return null;
        }
    }

    Object registered(String call) {
        return registrations.stream().filter(r -> r[0].equals(call)).map(r -> ((Object[]) r[1])).findFirst().orElseThrow()[0];
    }

    @Test
    void afterUnloadNoThreadOfThePluginIsLeft() throws Exception {
        try {
            noThreadLeftAfterUnload();
        } finally {
            // A failed run must not leave the project claimed for the tests that follow.
            System.clearProperty(CLAIM);
        }
    }

    void noThreadLeftAfterUnload() throws Exception {
        Set<Thread> before = Set.copyOf(Thread.getAllStackTraces().keySet());
        requestsHangUntilInterrupted();
        System.clearProperty(CLAIM);
        inProject("/opt/burp/first.jar");
        start(BurpSuiteEdition.PROFESSIONAL);
        assertTrue(System.getProperty(CLAIM, "").endsWith(" /opt/burp/first.jar"), "the copy claims the project");
        waitFor(() -> keysThread != null
                && pluginThreads(before).stream().noneMatch(t -> t.getName().equals("hirdman-radar-load")));
        // Work on every lane: a server check from the tab, a host check and a subdomain search from the context menu.
        // The tab's check comes first: a job that reads the Private box while it is ticked stops, as it should.
        Component tab = (Component) ((Object[]) registrations.stream()
                .filter(r -> r[0].equals("UserInterface.registerSuiteTab")).findFirst().orElseThrow()[1])[1];
        JCheckBox privateBox = find(tab, JCheckBox.class, "Private project: send nothing to the radar server");
        SwingUtilities.invokeAndWait(() -> {
            privateBox.doClick(0);
            privateBox.doClick(0);
        });
        waitFor(() -> requests.contains("hirdman-radar-ui"));
        ContextMenuItemsProvider menu = (ContextMenuItemsProvider) registered("UserInterface.registerContextMenuItemsProvider");
        JMenu items = (JMenu) menu.provideMenuItems(menuEvent("a.example.com")).get(0);
        find(items, JMenuItem.class, "Check a.example.com for leaks").doClick(0);
        JMenu domains = find(items, JMenu.class, "Find subdomains of");
        find(domains, JMenuItem.class, "example.com").doClick(0);
        // A job may ask for the limits first, so the requests are told apart by their threads.
        waitFor(() -> requests.stream().filter("hirdman-radar-http"::equals).count() >= 2);
        assertTrue(requests.contains("hirdman-radar-ui"), requests.toString());
        assertTrue(requests.stream().filter("hirdman-radar-http"::equals).count() >= 2, requests.toString());

        long start = System.nanoTime();
        long end = start + HirdmanRadar.UNLOAD_BUDGET.toNanos();
        unload.extensionUnloaded();
        unload = null;
        Duration took = Duration.ofNanos(System.nanoTime() - start);
        assertTrue(took.compareTo(HirdmanRadar.UNLOAD_BUDGET.plusMillis(500)) <= 0, "unload took " + took);
        // A thread that was interrupted at the end of the budget still needs a moment to leave.
        for (Thread t : pluginThreads(before)) {
            t.join(Math.max(1, TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime())) + JOIN_MARGIN_MS);
        }
        assertEquals(List.of(), pluginThreads(before).stream().map(Thread::getName).toList());
        // The unload dropped the claim, so another copy can take the project.
        assertEquals(null, System.getProperty(CLAIM), "unload dropped the claim");
    }

    ContextMenuEvent menuEvent(String host) {
        answers.put("HttpService.host", a -> host);
        answers.put("ContextMenuEvent.selectedRequestResponses", a -> List.of(burp(HttpRequestResponse.class)));
        return burp(ContextMenuEvent.class);
    }

    /** A registration that notes its deregistration as {@code name}. */
    Registration registration(String name, List<String> gone) {
        return Fakes.fake(Registration.class, (m, a) -> {
            if (m.equals("deregister")) {
                gone.add(name);
            }
            return m.equals("isRegistered") ? !gone.contains(name) : Fakes.DEFAULT;
        });
    }

    @Test
    void theMenuBarMenuAndTheHotkeysComeAndGoWithThePluginInEveryEdition() {
        List<String> gone = new CopyOnWriteArrayList<>();
        answers.put("MenuBar.registerMenu", a -> registration("menu", gone));
        answers.put("UserInterface.registerHotKeyHandler", a -> {
            assertEquals(2, a.length, "the overload with a named hotkey and no context");
            return registration("hotkey " + System.identityHashCode(a[0]), gone);
        });
        List<Object> themed = new CopyOnWriteArrayList<>();
        answers.put("UserInterface.applyThemeToComponent", a -> {
            themed.add(a[0]);
            return null;
        });
        start(BurpSuiteEdition.COMMUNITY_EDITION);
        JMenu menu = (JMenu) registered("MenuBar.registerMenu");
        assertEquals("Hirdman Radar", menu.getText());
        assertTrue(themed.contains(menu), "the menu takes Burp's theme");
        assertEquals(3, count("UserInterface.registerHotKeyHandler"), "three commands, each once");
        assertEquals(List.of(), gone);
        unload.extensionUnloaded();
        unload = null;
        assertEquals(4, gone.size(), gone.toString());
        assertTrue(gone.contains("menu"));
    }

    static final long JOIN_MARGIN_MS = 1500;
    static final String CLAIM = "pro.hirdman.radar.project-1";

    void inProject(String file) {
        answers.put("Project.id", a -> "project-1");
        answers.put("Extension.filename", a -> file);
    }

    final List<String> errorEvents = new CopyOnWriteArrayList<>();

    @Test
    void theFirstCopyClaimsTheProjectUntilUnload() {
        System.clearProperty(CLAIM);
        inProject("/opt/burp/second.jar");
        start(BurpSuiteEdition.PROFESSIONAL);
        assertTrue(System.getProperty(CLAIM, "").endsWith(" /opt/burp/second.jar"));
        assertEquals(2, count("Scanner.registerPassiveScanCheck"), "the issues and the subdomain search");
        assertEquals(List.of(), errorEvents);
        unload.extensionUnloaded();
        unload = null;
        assertEquals(null, System.getProperty(CLAIM));
    }

    @Test
    void aSecondCopyWarnsAndLeavesTrafficChecksAndAutomaticIssuesToTheFirst() {
        System.setProperty(CLAIM, "other-token /opt/burp/first.jar");
        try {
            inProject("/opt/burp/second.jar");
            start(BurpSuiteEdition.PROFESSIONAL);
            String warning = "Another copy of Hirdman Radar is loaded (/opt/burp/first.jar). Unload one in Extensions > Installed.";
            assertEquals(List.of(warning), errorEvents);
            assertEquals(0, count("Scanner.registerPassiveScanCheck"));
            assertEquals(1, count("Scanner.registerAuditIssueHandler"), "it only counts, so it is not left to the first copy");
            assertEquals(1, count("Scope.registerScopeChangeHandler"), "only the tab's");
            // Everything else works: the tab, the menus, the editor tab and the handlers.
            assertTrue(registered().containsAll(EVERY_EDITION), registered().toString());
            Component tab = (Component) ((Object[]) registrations.stream()
                    .filter(r -> r[0].equals("UserInterface.registerSuiteTab")).findFirst().orElseThrow()[1])[1];
            assertTrue(findText(tab, warning), "the tab names the other copy");
            unload.extensionUnloaded();
            unload = null;
            assertEquals("other-token /opt/burp/first.jar", System.getProperty(CLAIM), "the first copy keeps its claim");
        } finally {
            System.clearProperty(CLAIM);
        }
    }

    @Test
    void aBackedOffCopyReadsNoResponsesButStillDropsCredentialedRadarCalls() {
        System.setProperty(CLAIM, "other-token /opt/burp/first.jar");
        try {
            inProject("/opt/burp/second.jar");
            start(BurpSuiteEdition.PROFESSIONAL);
            HttpHandler handler = (HttpHandler) registered("Http.registerHttpHandler");
            handler.handleHttpResponseReceived(burp(HttpResponseReceived.class));
            assertFalse(calls.contains("HttpResponseReceived.initiatingRequest"), "no login page check: " + calls);
            assertFalse(calls.contains("HttpResponseReceived.toByteArray"), "no harvest of subdomains");
            assertSame(dropped, handler.handleHttpRequestToBeSent(radarCall("Authorization")),
                    "a radar call that Burp gave credentials is dropped");
            assertNotSame(dropped, handler.handleHttpRequestToBeSent(radarCall()), "one without them goes on");
        } finally {
            System.clearProperty(CLAIM);
        }
    }

    /** What {@code RequestToBeSentAction.drop()} gives through the fake factory. */
    final RequestToBeSentAction dropped = Fakes.fake(RequestToBeSentAction.class, Map.of());

    /** The plugin's own call to the Server URL of the fake settings, with these headers. */
    static HttpRequestToBeSent radarCall(String... headerNames) {
        ToolSource source = Fakes.fake(ToolSource.class, (m, a) -> switch (m) {
            case "toolType" -> ToolType.EXTENSIONS;
            case "isFromTool" -> List.of((ToolType[]) a[0]).contains(ToolType.EXTENSIONS);
            default -> Fakes.DEFAULT;
        });
        HttpService service = Fakes.fake(HttpService.class, Map.of("host", "radar.example.com", "port", 443, "secure", true));
        List<HttpHeader> headers = List.of(headerNames).stream()
                .map(n -> Fakes.fake(HttpHeader.class, Map.of("name", n, "value", "v"))).toList();
        return Fakes.fake(HttpRequestToBeSent.class, Map.of("toolSource", source, "httpService", service, "path", "/api/v1/jobs",
                "headers", headers, "isInScope", false));
    }

    @Test
    void theFirstCopyReadsResponses() {
        start(BurpSuiteEdition.PROFESSIONAL);
        ((HttpHandler) registered("Http.registerHttpHandler")).handleHttpResponseReceived(burp(HttpResponseReceived.class));
        assertTrue(calls.contains("HttpResponseReceived.initiatingRequest"), calls.toString());
    }

    @Test
    void aLoadThatFailsGivesTheProjectBack() {
        System.clearProperty(CLAIM);
        inProject("/opt/burp/radar.jar");
        answers.put("UserInterface.registerSuiteTab", a -> {
            throw new IllegalStateException("Burp refused the tab");
        });
        assertThrows(IllegalStateException.class, () -> start(BurpSuiteEdition.PROFESSIONAL));
        assertEquals(null, System.getProperty(CLAIM), "no claim is left behind");
        answers.remove("UserInterface.registerSuiteTab");
        start(BurpSuiteEdition.PROFESSIONAL);
        assertEquals(List.of(), errorEvents, "the next load is not told about another copy");
        assertTrue(System.getProperty(CLAIM, "").endsWith(" /opt/burp/radar.jar"));
        unload.extensionUnloaded();
        unload = null;
        assertEquals(null, System.getProperty(CLAIM));
    }

    static boolean findText(Component root, String text) {
        if (root instanceof javax.swing.text.JTextComponent t && t.isVisible() && text.equals(t.getText())) {
            return true;
        }
        if (root instanceof Container c) {
            for (Component child : c.getComponents()) {
                if (findText(child, text)) {
                    return true;
                }
            }
        }
        return false;
    }

    @Test
    void onlyProfessionalHasTheScanner() {
        assertTrue(HirdmanRadar.hasScanner(BurpSuiteEdition.PROFESSIONAL));
        assertFalse(HirdmanRadar.hasScanner(BurpSuiteEdition.COMMUNITY_EDITION));
        assertFalse(HirdmanRadar.hasScanner(BurpSuiteEdition.ENTERPRISE_EDITION));
    }
}
