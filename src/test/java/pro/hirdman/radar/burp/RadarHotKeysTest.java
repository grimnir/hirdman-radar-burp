package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import burp.api.montoya.ui.hotkey.HotKey;
import burp.api.montoya.ui.hotkey.HotKeyContext;
import burp.api.montoya.ui.hotkey.HotKeyEvent;
import burp.api.montoya.ui.hotkey.HotKeyHandler;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import javax.swing.JPanel;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.jobs.Job;
import pro.hirdman.radar.jobs.JobKind;
import pro.hirdman.radar.jobs.JobQueue;
import pro.hirdman.radar.jobs.JobRunner;
import pro.hirdman.radar.jobs.MetaGate;
import pro.hirdman.radar.jobs.Sleeper;
import pro.hirdman.radar.jobs.TestJobs;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.ui.SendConfirm;

class RadarHotKeysTest {

    // An invalid server makes every job fail at once, so nothing reaches the network.
    final ResultStore store = new ResultStore();
    final JobRunner runner = new JobRunner(() -> null, store, new MetaGate(), Sleeper.real(),
            () -> new JobRunner.RunOptions(null, "test", false, 5, true), e -> { }, e -> { });
    final JobQueue queue = new JobQueue(runner, j -> { }, TestJobs.timer());
    final List<String> asked = new ArrayList<>();
    boolean agree;
    final SendConfirm confirm = q -> {
        asked.add(q);
        return agree;
    };
    final List<List<String>> revealed = new ArrayList<>();
    final List<String> told = new ArrayList<>();
    boolean off;
    final RadarHotKeys keys = new RadarHotKeys(new RadarMenu(queue, new JPanel(), confirm, () -> off, revealed::add, store::host,
            rows -> { }), told::add, Runnable::run);

    @AfterEach
    void tearDown() {
        queue.shutdown();
    }

    static HotKeyEvent event(String... hosts) {
        return fake(HotKeyEvent.class, Map.of("selectedRequestResponses",
                List.of(hosts).stream().map(RadarMenuTest::rr).toList()));
    }

    void press(String command, HotKeyEvent e) {
        keys.handler(command).handle(e);
    }

    @Test
    void checkSendsTheSelectedHostsAsTheMenuDoes() {
        press(RadarHotKeys.CHECK, event("VPN.example.com", "10.0.0.1", "a.example.com"));
        List<Job> jobs = queue.jobs();
        assertEquals(1, jobs.size());
        assertEquals(JobKind.CHECK_HOSTS, jobs.get(0).kind());
        assertEquals(List.of("vpn.example.com", "a.example.com"), jobs.get(0).hosts());
        assertEquals(List.of(), asked);
    }

    @Test
    void checkAsksBeforeMoreHostsThanOneServerCheckTakes() {
        String[] hosts = IntStream.range(0, 51).mapToObj(i -> "h" + i + ".example.com").toArray(String[]::new);
        press(RadarHotKeys.CHECK, event(hosts));
        assertEquals(List.of("Send 51 host names to the Hirdman Radar server for a leak check?"), asked);
        assertTrue(queue.jobs().isEmpty());
    }

    @Test
    void aPrivateProjectRefusesTheChecksAndStillShowsTheTab() {
        off = true;
        press(RadarHotKeys.CHECK, event("a.example.com"));
        press(RadarHotKeys.FIND, event("a.example.com"));
        assertEquals(List.of(RadarHotKeys.PRIVATE, RadarHotKeys.PRIVATE), told);
        assertTrue(queue.jobs().isEmpty());
        press(RadarHotKeys.SHOW, event("a.example.com"));
        assertEquals(List.of(List.of("a.example.com")), revealed);
    }

    @Test
    void findChecksTheDomainOfTheFirstSelectedHost() {
        press(RadarHotKeys.FIND, event("10.0.0.1", "vpn.b.example.co.uk", "a.other.com"));
        List<Job> jobs = queue.jobs();
        assertEquals(1, jobs.size());
        assertEquals(JobKind.FIND_AND_CHECK, jobs.get(0).kind());
        assertEquals("example.co.uk", jobs.get(0).domain());
    }

    @Test
    void theMessageEditorsRequestCounts() {
        Map<String, Object> answers = new HashMap<>();
        answers.put("messageEditorRequestResponse", Optional.of(fake(MessageEditorHttpRequestResponse.class,
                Map.of("requestResponse", RadarMenuTest.rr("a.example.com")))));
        press(RadarHotKeys.SHOW, fake(HotKeyEvent.class, answers));
        assertEquals(List.of(List.of("a.example.com")), revealed);
    }

    @Test
    void nothingSelectedDoesNothing() {
        for (String command : List.of(RadarHotKeys.CHECK, RadarHotKeys.SHOW, RadarHotKeys.FIND)) {
            press(command, event());
            press(command, event("10.0.0.1"));
        }
        assertTrue(queue.jobs().isEmpty());
        assertEquals(List.of(List.of("10.0.0.1")), revealed, "the tab may show an IP's row");
        assertEquals(List.of(), told);
    }

    @Test
    void aHugeSelectionStopsAtAThousandHosts() {
        AtomicInteger read = new AtomicInteger();
        List<HttpRequestResponse> selected = new ArrayList<>();
        for (int i = 0; i < 1500; i++) {
            HttpRequestResponse plain = RadarMenuTest.rr("h" + i + ".example.com");
            selected.add(fake(HttpRequestResponse.class, (m, a) -> {
                read.incrementAndGet();
                return m.equals("request") ? plain.request() : Fakes.DEFAULT;
            }));
        }
        agree = true;
        press(RadarHotKeys.CHECK, fake(HotKeyEvent.class, Map.of("selectedRequestResponses", selected)));
        assertEquals(RadarMenu.MAX_HOSTS, read.get());
        assertEquals(RadarMenu.MAX_HOSTS, queue.jobs().get(0).hosts().size());
    }

    private static Registration registration(List<String> gone, String name) {
        return fake(Registration.class, (m, a) -> {
            if (m.equals("deregister")) {
                gone.add(name);
                return Fakes.DEFAULT;
            }
            return false; // isRegistered is not trusted for hotkeys
        });
    }

    /** A UI whose context-free call and context call throw as told; calls are noted as "free name" or "CONTEXT name". */
    private List<Registration> register(boolean freeThrows, boolean contextThrows, List<String> calls, List<String> gone,
            List<String> logged) {
        UserInterface ui = fake(UserInterface.class, (m, a) -> {
            boolean free = a.length == 2;
            HotKey hotKey = (HotKey) a[free ? 0 : 1];
            calls.add((free ? "free " : a[0] + " ") + hotKey.name());
            if (free ? freeThrows : contextThrows) {
                throw new IllegalArgumentException("taken");
            }
            return registration(gone, calls.get(calls.size() - 1));
        });
        return keys.register(ui, (name, k) -> fake(HotKey.class, Map.of("name", name, "hotkey", k)), logged::add);
    }

    @Test
    void eachCommandIsRegisteredOnceWithoutAContext() {
        List<String> calls = new ArrayList<>();
        List<String> gone = new ArrayList<>();
        List<String> logged = new ArrayList<>();
        List<Registration> registrations = register(false, false, calls, gone, logged);
        assertEquals(3, registrations.size());
        assertEquals(List.of("free " + RadarHotKeys.CHECK, "free " + RadarHotKeys.SHOW, "free " + RadarHotKeys.FIND), calls);
        assertEquals(List.of(), logged);
        registrations.forEach(Registration::deregister);
        assertEquals(calls, gone);
    }

    @Test
    void whenTheContextFreeCallThrowsTheMessageEditorIsUsedOncePerCommand() {
        List<String> calls = new ArrayList<>();
        List<String> gone = new ArrayList<>();
        List<String> logged = new ArrayList<>();
        List<Registration> registrations = register(true, false, calls, gone, logged);
        assertEquals(3, registrations.size());
        assertEquals(6, calls.size());
        assertEquals(3, calls.stream().filter(c -> c.startsWith(HotKeyContext.HTTP_MESSAGE_EDITOR + " ")).count());
        assertEquals(List.of(), logged);
        registrations.forEach(Registration::deregister);
        assertEquals(3, gone.size());
    }

    @Test
    void whenBothCallsThrowEachCommandIsLoggedOnceAndNothingIsThrown() {
        List<String> calls = new ArrayList<>();
        List<String> logged = new ArrayList<>();
        List<Registration> registrations = register(true, true, calls, new ArrayList<>(), logged);
        assertEquals(List.of(), registrations);
        assertEquals(3, logged.size());
        for (String command : List.of(RadarHotKeys.CHECK, RadarHotKeys.SHOW, RadarHotKeys.FIND)) {
            assertEquals(1, logged.stream().filter(l -> l.contains("\"" + command + "\"")).count(), logged.toString());
        }
        assertTrue(logged.get(0).contains("it is still in the context menu and the command palette"), logged.get(0));
    }

    @Test
    void anAnswerOfIsRegisteredFalseIsNotARefusal() {
        List<String> logged = new ArrayList<>();
        assertEquals(3, register(false, false, new ArrayList<>(), new ArrayList<>(), logged).size());
        assertEquals(List.of(), logged);
    }

    @Test
    void findUsesTheCombinationOfTheDocs() {
        assertEquals("Ctrl+Alt+Shift+Y", RadarHotKeys.KEYS.get(RadarHotKeys.FIND));
    }

    @Test
    void theHandlersWorkAndUnloadTakesTheRegistrationsBack() {
        Map<String, HotKeyHandler> handlers = new java.util.concurrent.ConcurrentHashMap<>();
        List<String> keysSeen = new ArrayList<>();
        List<String> gone = new ArrayList<>();
        UserInterface ui = fake(UserInterface.class, (m, a) -> {
            if (!m.equals("registerHotKeyHandler") || a.length != 2 || !(a[0] instanceof HotKey hotKey)) {
                throw new AssertionError("only the context-free overload: " + m);
            }
            keysSeen.add(hotKey.hotkey());
            handlers.put(hotKey.name(), (HotKeyHandler) a[1]);
            return registration(gone, hotKey.name());
        });
        List<Registration> registrations = keys.register(ui, (name, k) -> fake(HotKey.class, Map.of("name", name, "hotkey", k)),
                told::add);
        assertEquals(List.of("Ctrl+Alt+Shift+R", "Ctrl+Alt+Shift+T", "Ctrl+Alt+Shift+Y"), keysSeen);
        handlers.get(RadarHotKeys.CHECK).handle(event("a.example.com"));
        assertEquals(List.of("a.example.com"), queue.jobs().get(0).hosts());
        handlers.get(RadarHotKeys.CHECK).handle(event());
        handlers.get(RadarHotKeys.SHOW).handle(event());
        assertEquals(1, queue.jobs().size());
        registrations.forEach(Registration::deregister);
        assertEquals(3, gone.size());
    }
}
