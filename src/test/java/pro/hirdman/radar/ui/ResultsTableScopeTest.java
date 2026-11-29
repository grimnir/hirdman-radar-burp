package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.model.ResultStore;

/** The scope of the rows is asked in the background; the model swaps the answer in on the event thread. */
class ResultsTableScopeTest {

    static final String D = "example.com";

    final ResultStore store = new ResultStore();
    final Set<String> scope = java.util.concurrent.ConcurrentHashMap.newKeySet();
    final AtomicBoolean askedOnEdt = new AtomicBoolean();
    final AtomicBoolean asked = new AtomicBoolean();
    final List<String> askedHosts = new java.util.concurrent.CopyOnWriteArrayList<>();
    volatile CountDownLatch hold = new CountDownLatch(0);
    final ExecutorService background = Executors.newSingleThreadExecutor();

    @AfterEach
    void tearDown() {
        background.shutdownNow();
    }

    void checked(String host) {
        store.apply(D, new Check(false, host, 0, 0, 0, 0, 1, true, List.of()), Instant.EPOCH);
    }

    static <T> T onEdt(Supplier<T> work) {
        return Edt.call(work);
    }

    ResultsTableModel model() {
        return onEdt(() -> {
            ResultsTableModel m = new ResultsTableModel(store, h -> {
                asked.set(true);
                askedHosts.add(h);
                if (SwingUtilities.isEventDispatchThread()) {
                    askedOnEdt.set(true);
                }
                try {
                    hold.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return scope.contains(h);
            });
            m.scopeInBackground(background, SwingUtilities::invokeLater, m::refresh);
            m.setDomain(D);
            return m;
        });
    }

    static void until(BooleanSupplier condition) throws Exception {
        long end = System.nanoTime() + 5_000_000_000L;
        while (!condition.getAsBoolean() && System.nanoTime() < end) {
            Thread.sleep(5);
        }
        assertTrue(condition.getAsBoolean());
    }

    static String scopeOf(ResultsTableModel m, String host) {
        return onEdt(() -> {
            for (int i = 0; i < m.getRowCount(); i++) {
                if (m.rowAt(i).host().equals(host)) {
                    return m.text(i, ResultsTableModel.SCOPE);
                }
            }
            return "no row";
        });
    }

    @Test
    void theEventThreadNeverAsksBurpsScope() throws Exception {
        checked("a.example.com");
        checked("b.example.com");
        scope.add("a.example.com");
        ResultsTableModel m = model();
        until(() -> scopeOf(m, "b.example.com").equals("out"));
        assertEquals("in", scopeOf(m, "a.example.com"));
        scope.add("b.example.com");
        onEdt(() -> {
            m.forgetScope();
            m.refresh();
            return null;
        });
        until(() -> scopeOf(m, "b.example.com").equals("in"));
        checked("c.example.com");
        onEdt(() -> {
            m.refresh();
            return null;
        });
        until(() -> scopeOf(m, "c.example.com").equals("out"));
        assertTrue(asked.get());
        assertFalse(askedOnEdt.get());
    }

    @Test
    void theOldAnswerStaysUntilTheNewOneArrives() throws Exception {
        checked("a.example.com");
        checked("b.example.com");
        scope.add("a.example.com");
        ResultsTableModel m = model();
        until(() -> scopeOf(m, "b.example.com").equals("out"));
        hold = new CountDownLatch(1);
        scope.add("b.example.com");
        scope.remove("a.example.com");
        onEdt(() -> {
            m.forgetScope();
            m.refresh();
            m.setFilter(ResultsFilter.IN_SCOPE);
            return null;
        });
        // The answer is still on its way: the rows keep the values they had.
        assertEquals(List.of("a.example.com"), hostsOf(m));
        hold.countDown();
        until(() -> hostsOf(m).equals(List.of("b.example.com")));
        assertFalse(askedOnEdt.get());
    }

    @Test
    void theOutOfScopeCountFollowsTheNewMap() throws Exception {
        store.apply(D, new Check(false, "a.example.com", 0, 0, 0, 0, 1, true,
                List.of(new pro.hirdman.radar.api.ServerEvent.Finding("k", "high", "tentative", "Leak", "", "", ""))), Instant.EPOCH);
        ResultsTableModel m = model();
        until(() -> onEdt(m::leaksOutOfScope) == 1);
        scope.add("a.example.com");
        onEdt(() -> {
            m.forgetScope();
            m.refresh();
            return null;
        });
        until(() -> onEdt(m::leaksOutOfScope) == 0);
    }

    void refresh(ResultsTableModel m) {
        onEdt(() -> {
            m.refresh();
            return null;
        });
    }

    @Test
    void aNewHostAsksOnlyForItself() throws Exception {
        checked("a.example.com");
        checked("b.example.com");
        ResultsTableModel m = model();
        until(() -> scopeOf(m, "b.example.com").equals("out"));
        askedHosts.clear();
        // Out of scope: a host not asked yet shows "in", so "out" is Burp's answer.
        checked("c.example.com");
        refresh(m);
        until(() -> scopeOf(m, "c.example.com").equals("out"));
        assertEquals(List.of("c.example.com"), askedHosts);
        assertEquals("out", scopeOf(m, "a.example.com"));
    }

    @Test
    void anOldAnswerAfterForgetScopeLeadsToANewAsk() throws Exception {
        checked("a.example.com");
        ResultsTableModel m = model();
        until(() -> scopeOf(m, "a.example.com").equals("out"));
        askedHosts.clear();
        hold = new CountDownLatch(1);
        checked("b.example.com");
        refresh(m);
        until(() -> !askedHosts.isEmpty());
        // The scope changes while the answer is on its way.
        scope.add("a.example.com");
        onEdt(() -> {
            m.forgetScope();
            return null;
        });
        hold.countDown();
        until(() -> scopeOf(m, "a.example.com").equals("in"));
        assertTrue(askedHosts.stream().filter("a.example.com"::equals).count() == 1);
    }

    @Test
    void aTaskDroppedOnCloseLeavesTheOldValues() throws Exception {
        checked("a.example.com");
        ResultsTableModel m = onEdt(() -> {
            ResultsTableModel x = new ResultsTableModel(store, h -> {
                asked.set(true);
                return false;
            });
            x.scopeInBackground(r -> { }, SwingUtilities::invokeLater, x::refresh);
            x.setDomain(D);
            x.forgetScope();
            x.refresh();
            return x;
        });
        assertEquals("in", scopeOf(m, "a.example.com"));
        assertFalse(asked.get());
    }

    @Test
    void aRowsScopeAfterADomainSwitchIsThatDomains() throws Exception {
        checked("a.example.com");
        store.apply("other.org", new Check(false, "x.other.org", 0, 0, 0, 0, 1, true, List.of()), Instant.EPOCH);
        scope.add("x.other.org");
        ResultsTableModel m = model();
        until(() -> scopeOf(m, "a.example.com").equals("out"));
        onEdt(() -> {
            m.setDomain("other.org");
            return null;
        });
        // A host not asked yet shows "in" too, so wait for the ask itself.
        until(() -> askedHosts.contains("x.other.org"));
        until(() -> scopeOf(m, "x.other.org").equals("in"));
        assertFalse(askedOnEdt.get());
    }

    static List<String> hostsOf(ResultsTableModel m) {
        return onEdt(() -> {
            List<String> out = new java.util.ArrayList<>();
            for (int i = 0; i < m.getRowCount(); i++) {
                out.add(m.rowAt(i).host());
            }
            return out;
        });
    }
}
