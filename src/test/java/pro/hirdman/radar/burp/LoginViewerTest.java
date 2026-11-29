package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import java.awt.Component;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.swing.JLabel;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.HostResult;

class LoginViewerTest {

    /** The debounce and the worker run when a test says so. */
    static final class Manual implements LoginViewer.Debounce, java.util.concurrent.Executor {
        Runnable pending;
        final Deque<Runnable> queue = new ArrayDeque<>();
        int stops;

        @Override
        public void restart(Runnable action) {
            pending = action;
        }

        @Override
        public void stop() {
            pending = null;
            stops++;
        }

        void fire() {
            Runnable r = pending;
            pending = null;
            r.run();
        }

        @Override
        public void execute(Runnable task) {
            queue.add(task);
        }

        void work() {
            while (!queue.isEmpty()) {
                queue.poll().run();
            }
        }
    }

    final Manual clock = new Manual();
    final List<String> lookups = new ArrayList<>();
    /** The page each host has; a host not here has none. */
    final Map<String, HttpRequestResponse> pages = new HashMap<>();
    final List<HttpRequestResponse> shown = new ArrayList<>();
    final LoginViewer.Editors editors = new LoginViewer.Editors() {
        @Override
        public Component component() {
            return new JLabel("editors");
        }

        @Override
        public void show(HttpRequestResponse item) {
            shown.add(item);
        }
    };

    LoginViewer viewer(int cache) {
        return new LoginViewer(editors, rows -> find(rows), clock, Runnable::run, cache);
    }

    Map<String, HttpRequestResponse> find(Collection<HostResult> rows) {
        Map<String, HttpRequestResponse> out = new HashMap<>();
        for (HostResult r : rows) {
            lookups.add(r.host());
            HttpRequestResponse p = pages.get(r.host());
            if (p != null) {
                out.put(LoginLookup.key(r), p);
            }
        }
        return out;
    }

    static HostResult row(String host) {
        return BurpOrganizerTest.row(host, BurpOrganizerTest.OWA, 1, 0, 0);
    }

    HttpRequestResponse page(String host) {
        HttpRequestResponse p = BurpOrganizerTest.item(BurpOrganizerTest.request("https://" + host + "/owa/"),
                BurpOrganizerTest.response(200, MimeType.HTML, "<form>"), "");
        pages.put(host, p);
        return p;
    }

    @Test
    void aRowWithoutALoginPageOrNoRowLooksNothingUp() {
        LoginViewer v = viewer(200);
        v.show(null, clock);
        assertEquals(LoginViewer.PICK, v.message());
        v.show(BurpOrganizerTest.row("a.example.com", null, 1, 0, 0), clock);
        assertEquals(LoginViewer.NO_LOGIN, v.message());
        assertNull(clock.pending);
        assertEquals(List.of(), lookups);
    }

    @Test
    void theLookupWaitsForTheDebounceAndRunsOnTheWorker() {
        HttpRequestResponse p = page("a.example.com");
        LoginViewer v = viewer(200);
        v.show(row("a.example.com"), clock);
        assertEquals(LoginViewer.LOOKING, v.message());
        assertEquals(List.of(), lookups);
        assertTrue(clock.queue.isEmpty(), "nothing is queued before the debounce fires");
        clock.fire();
        assertEquals(List.of(), lookups, "the lookup is on the worker, not on the thread of the timer");
        assertEquals(1, clock.queue.size());
        clock.work();
        assertEquals(List.of("a.example.com"), lookups);
        assertEquals(List.of(p), shown);
        assertSame(p, v.shown());
        assertNull(v.message());
    }

    @Test
    void aQuickRunOfSelectionsLooksUpOnlyTheLastRow() {
        page("c.example.com");
        LoginViewer v = viewer(200);
        v.show(row("a.example.com"), clock);
        v.show(row("b.example.com"), clock);
        v.show(row("c.example.com"), clock);
        clock.fire();
        clock.work();
        assertEquals(List.of("c.example.com"), lookups);
    }

    @Test
    void anAnswerForARowThatIsNoLongerSelectedIsDropped() {
        page("a.example.com");
        LoginViewer v = viewer(200);
        v.show(row("a.example.com"), clock);
        clock.fire();
        v.show(row("b.example.com"), clock);
        clock.work();
        assertEquals(List.of(), shown);
        assertEquals(LoginViewer.LOOKING, v.message());
    }

    @Test
    void theSameRowShownAgainDoesNotStartAnotherLookup() {
        LoginViewer v = viewer(200);
        v.show(row("a.example.com"), clock);
        clock.fire();
        v.show(row("a.example.com"), clock);
        assertNull(clock.pending, "the pending lookup is not restarted");
        clock.work();
        v.show(row("a.example.com"), clock);
        assertNull(clock.pending);
        assertEquals(List.of("a.example.com"), lookups);
    }

    @Test
    void aFoundPageAndANotFoundAnswerAreBothCached() {
        HttpRequestResponse p = page("a.example.com");
        LoginViewer v = viewer(200);
        for (String h : List.of("a.example.com", "none.example.com")) {
            v.show(row(h), clock);
            clock.fire();
            clock.work();
        }
        assertEquals(LoginViewer.NOT_FOUND, v.message());
        assertEquals(2, v.cached());
        v.show(row("a.example.com"), clock);
        assertSame(p, v.shown(), "from the cache at once");
        assertNull(clock.pending);
        v.show(row("none.example.com"), clock);
        assertEquals(LoginViewer.NOT_FOUND, v.message());
        assertNull(clock.pending);
        assertEquals(List.of("a.example.com", "none.example.com"), lookups);
    }

    @Test
    void theCacheHoldsTwoHundredHostsAndDropsTheLeastRecentlyUsed() {
        LoginViewer v = viewer(LoginViewer.CACHE);
        assertEquals(200, LoginViewer.CACHE);
        for (int i = 0; i < 200; i++) {
            v.show(row("h" + i + ".example.com"), clock);
            clock.fire();
            clock.work();
        }
        assertEquals(200, v.cached());
        // h0 is used again, so h1 is the oldest.
        v.show(row("h0.example.com"), clock);
        v.show(row("extra.example.com"), clock);
        clock.fire();
        clock.work();
        assertEquals(200, v.cached());
        lookups.clear();
        v.show(row("h0.example.com"), clock);
        assertNull(clock.pending, "h0 stayed");
        v.show(row("h1.example.com"), clock);
        assertTrue(clock.pending != null, "h1 went");
        assertEquals(List.of(), lookups);
    }

    @Test
    void aDifferentLoginPageOfTheSameHostIsAnotherEntry() {
        LoginViewer v = viewer(200);
        v.show(row("a.example.com"), clock);
        clock.fire();
        clock.work();
        v.show(BurpOrganizerTest.row("a.example.com", BurpOrganizerTest.FORM, 1, 0, 0), clock);
        assertTrue(clock.pending != null);
    }

    @Test
    void lookAgainForgetsTheEntryAndAsksAgain() {
        LoginViewer v = viewer(200);
        v.show(row("a.example.com"), clock);
        clock.fire();
        clock.work();
        assertEquals(LoginViewer.NOT_FOUND, v.message());
        HttpRequestResponse p = page("a.example.com");
        v.lookAgain.doClick(0);
        clock.fire();
        clock.work();
        assertSame(p, v.shown());
        assertEquals(List.of("a.example.com", "a.example.com"), lookups);
    }

    @Test
    void closingForgetsEverythingStopsTheTimerAndIgnoresLateAnswers() {
        page("a.example.com");
        LoginViewer v = viewer(200);
        v.show(row("a.example.com"), clock);
        clock.fire();
        v.close();
        clock.work();
        assertEquals(List.of(), shown);
        assertEquals(0, v.cached());
        assertTrue(clock.stops >= 1);
        v.show(row("b.example.com"), clock);
        assertNull(clock.pending);
        assertEquals(List.of("a.example.com"), lookups);
    }

    @Test
    void closingFromAnotherThreadLeavesTheCacheToTheEdt() {
        List<Runnable> later = new ArrayList<>();
        LoginViewer v = new LoginViewer(editors, rows -> find(rows), clock, later::add, 200);
        v.show(row("a.example.com"), clock);
        clock.fire();
        clock.work();
        later.forEach(Runnable::run);
        later.clear();
        assertEquals(1, v.cached());
        v.close();
        assertEquals(1, v.cached(), "cleared on the EDT, not on the closing thread");
        v.show(row("b.example.com"), clock);
        assertNull(clock.pending, "closed at once");
        later.forEach(Runnable::run);
        assertEquals(0, v.cached());
    }

    @Test
    void aFailingLookupSaysSoAndIsNotCached() {
        LoginViewer v = new LoginViewer(editors, rows -> {
            throw new IllegalStateException("Burp is closing");
        }, clock, Runnable::run, 200);
        v.show(row("a.example.com"), clock);
        clock.fire();
        clock.work();
        assertEquals(LoginViewer.FAILED, v.message());
        assertEquals(0, v.cached());
        // A refresh of the table shows the same row again: no new walk of Burp's history.
        v.show(row("a.example.com"), clock);
        assertNull(clock.pending);
        assertTrue(clock.queue.isEmpty());
        // Look again tries once more, and so does coming back from another host.
        v.lookAgain.doClick(0);
        assertTrue(clock.pending != null);
        clock.fire();
        v.show(row("b.example.com"), clock);
        v.show(row("a.example.com"), clock);
        assertTrue(clock.pending != null);
    }

    @Test
    void theRealLookupFindsTheStoredPageInTheSiteMap() {
        BurpOrganizerTest base = new BurpOrganizerTest();
        base.siteMapUrls.add("https://mail.example.com/owa/auth/logon.aspx");
        HttpRequestResponse stored = BurpOrganizerTest.item(
                BurpOrganizerTest.request("https://mail.example.com/owa/auth/logon.aspx"),
                BurpOrganizerTest.response(200, MimeType.HTML, "<form>"), "");
        base.siteMapItems.add(stored);
        LoginViewer v = new LoginViewer(editors, base.lookup()::find, clock, Runnable::run, 200);
        v.show(row("mail.example.com"), clock);
        clock.fire();
        clock.work();
        assertSame(stored, v.shown());
        assertEquals(1, base.siteMapWalks);
    }

    @Test
    void theSwingDebounceFiresOnceAfterTheLastRestartAndNotAfterAStop() throws Exception {
        LoginViewer.SwingDebounce d = new LoginViewer.SwingDebounce(20);
        CountDownLatch fired = new CountDownLatch(1);
        List<Integer> runs = new ArrayList<>();
        javax.swing.SwingUtilities.invokeAndWait(() -> {
            d.restart(() -> runs.add(1));
            d.restart(() -> {
                runs.add(2);
                fired.countDown();
            });
        });
        assertTrue(fired.await(5, TimeUnit.SECONDS));
        assertEquals(List.of(2), runs);
        javax.swing.SwingUtilities.invokeAndWait(() -> {
            d.restart(() -> runs.add(3));
            d.stop();
        });
        Thread.sleep(150);
        javax.swing.SwingUtilities.invokeAndWait(() -> { });
        assertEquals(List.of(2), runs);
        assertEquals(300, LoginViewer.DEBOUNCE_MILLIS);
    }

    @Test
    void theBurpEditorsAreReadOnlyAndTheResponseSearchesForPassword() {
        List<String> calls = new ArrayList<>();
        List<Object> options = new ArrayList<>();
        HttpRequestEditor request = fake(HttpRequestEditor.class, (m, a) -> {
            calls.add("request." + m);
            return m.equals("uiComponent") ? new JLabel("request") : Fakes.DEFAULT;
        });
        HttpResponseEditor response = fake(HttpResponseEditor.class, (m, a) -> {
            calls.add("response." + m + (a.length > 0 && a[0] instanceof String s ? "(" + s + ")" : ""));
            return m.equals("uiComponent") ? new JLabel("response") : Fakes.DEFAULT;
        });
        UserInterface ui = fake(UserInterface.class, (m, a) -> {
            if (m.equals("createHttpRequestEditor") || m.equals("createHttpResponseEditor")) {
                options.add(List.of((EditorOptions[]) a[0]));
                return m.equals("createHttpRequestEditor") ? request : response;
            }
            return Fakes.DEFAULT;
        });
        MontoyaApi api = fake(MontoyaApi.class, Map.of("userInterface", ui));
        LoginViewer.Editors e = LoginViewer.montoya(api);
        assertEquals(List.of(List.of(EditorOptions.READ_ONLY), List.of(EditorOptions.READ_ONLY)), options);
        assertTrue(e.component() != null);
        HttpRequestResponse p = BurpOrganizerTest.item(BurpOrganizerTest.request("https://a.example.com/owa/"),
                BurpOrganizerTest.response(200, MimeType.HTML, "<form>"), "");
        e.show(p);
        assertEquals(List.of("request.setRequest", "response.setResponse", "response.setSearchExpression(password)"),
                calls.stream().filter(c -> c.contains(".set")).toList());
        assertFalse(calls.stream().anyMatch(c -> c.contains("isModified")));
    }

    @Test
    void theTabHasALookAgainButton() {
        LoginViewer v = viewer(200);
        assertEquals("Look again", v.lookAgain.getText());
        assertEquals(2, ((javax.swing.JPanel) v.component()).getComponentCount());
    }
}
