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

    @Test
    void aHotkeyBurpRefusesIsLoggedAndTheOthersStillCount() {
        List<String> registered = new ArrayList<>();
        UserInterface ui = fake(UserInterface.class, (m, a) -> {
            HotKey hotKey = (HotKey) a[1];
            if (hotKey.name().equals(RadarHotKeys.SHOW)) {
                throw new IllegalArgumentException("taken");
            }
            registered.add(hotKey.name());
            return fake(Registration.class, Map.of());
        });
        List<String> errors = new ArrayList<>();
        List<Registration> registrations = keys.register(ui, (name, k) -> fake(HotKey.class, Map.of("name", name, "hotkey", k)),
                (m, e) -> errors.add(m + ": " + e.getMessage()));
        assertEquals(10, registrations.size());
        assertEquals(10, registered.size());
        assertEquals(5, errors.size());
        assertEquals("Hirdman Radar: Burp did not take the hotkey Ctrl+Alt+Shift+T of \"Hirdman Radar: Show in Hirdman Radar tab\""
                + ": taken", errors.get(0));
    }

    @Test
    void theThreeCommandsAreRegisteredInEveryContextAndCanBeTakenBack() {
        List<String> registered = new CopyOnWriteArrayList<>();
        List<String> gone = new CopyOnWriteArrayList<>();
        Map<String, HotKeyHandler> handlers = new java.util.concurrent.ConcurrentHashMap<>();
        UserInterface ui = fake(UserInterface.class, (m, a) -> {
            if (!m.equals("registerHotKeyHandler") || a.length != 3 || !(a[1] instanceof HotKey hotKey)) {
                throw new AssertionError("only the non-deprecated overload: " + m);
            }
            String name = ((HotKeyContext) a[0]) + " " + hotKey.name() + " " + hotKey.hotkey();
            registered.add(name);
            handlers.put(hotKey.name(), (HotKeyHandler) a[2]);
            return fake(Registration.class, (rm, ra) -> {
                if (rm.equals("deregister")) {
                    gone.add(name);
                }
                return Fakes.DEFAULT;
            });
        });
        List<Registration> registrations = keys.register(ui, (name, k) -> fake(HotKey.class, Map.of("name", name, "hotkey", k)),
                (m, e) -> told.add(m));
        assertEquals(15, registered.size());
        for (HotKeyContext c : HotKeyContext.values()) {
            assertTrue(registered.contains(c + " Hirdman Radar: Check selected hosts for leaks Ctrl+Alt+Shift+R"), registered.toString());
            assertTrue(registered.contains(c + " Hirdman Radar: Show in Hirdman Radar tab Ctrl+Alt+Shift+T"), registered.toString());
            assertTrue(registered.contains(c + " Hirdman Radar: Find and check domain of selected host Ctrl+Alt+Shift+D"),
                    registered.toString());
        }
        handlers.get(RadarHotKeys.CHECK).handle(event("a.example.com"));
        assertEquals(List.of("a.example.com"), queue.jobs().get(0).hosts());
        registrations.forEach(Registration::deregister);
        assertEquals(registered, gone);
    }
}
