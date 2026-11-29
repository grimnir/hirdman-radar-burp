package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.persistence.PersistedObject;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.jobs.TestJobs;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.ResultsJson;

@Timeout(20)
class ProjectStoreTest {

    /** The single key of 0.1. */
    static final String LEGACY = "hirdman.radar.results";
    /** The per-domain keys of 0.2. */
    static final String OLD_EXAMPLE = "hirdman.radar.domain.example.com";
    static final String OLD_OTHER = "hirdman.radar.domain.other.org";
    static final String EXAMPLE = "hirdman.radar.v3.domain.example.com";
    static final String OTHER = "hirdman.radar.v3.domain.other.org";

    final Map<String, String> strings = new TreeMap<>();
    final List<String> written = new CopyOnWriteArrayList<>();
    final List<String> errors = new CopyOnWriteArrayList<>();

    final List<Throwable> causes = new CopyOnWriteArrayList<>();

    /** Burp's logToError(String, Throwable): the message and its cause apart. */
    void error(String message, Throwable cause) {
        errors.add(message);
        causes.add(cause);
    }
    RuntimeException writeFailure;
    /** When set, only writes to this key fail. */
    String failingKey;
    RuntimeException deleteFailure;

    /** While set, reading a saved block waits for it: the load is still going on. */
    volatile CountDownLatch readGate;
    final CountDownLatch reading = new CountDownLatch(1);
    volatile String readerThread;
    RuntimeException keysFailure;
    /** How many more times listing the keys fails; below zero, every time. */
    int keysFailuresLeft = -1;
    /** When set, reading this key fails. */
    String failingRead;
    final AtomicInteger reads = new AtomicInteger();

    final PersistedObject data = fake(PersistedObject.class, (m, a) -> switch (m) {
        case "getString" -> {
            CountDownLatch gate = readGate;
            if (gate != null) {
                readerThread = Thread.currentThread().getName();
                reading.countDown();
                gate.await();
            }
            reads.incrementAndGet();
            if (a[0].equals(failingRead)) {
                throw new IllegalStateException("Burp broke reading " + a[0]);
            }
            yield strings.get((String) a[0]);
        }
        case "stringKeys" -> {
            if (keysFailure != null && keysFailuresLeft != 0) {
                keysFailuresLeft--;
                throw keysFailure;
            }
            yield Set.copyOf(strings.keySet());
        }
        case "setString" -> {
            if (writeFailure != null && (failingKey == null || failingKey.equals(a[0]))) {
                throw writeFailure;
            }
            written.add((String) a[0]);
            strings.put((String) a[0], (String) a[1]);
            yield null;
        }
        case "deleteString" -> {
            if (deleteFailure != null) {
                throw deleteFailure;
            }
            written.add("-" + a[0]);
            strings.remove((String) a[0]);
            yield null;
        }
        case "setBoolean", "deleteBoolean" -> {
            written.add("boolean " + a[0]);
            yield null;
        }
        default -> Fakes.DEFAULT;
    });
    /** The store's clock, in nanoseconds. */
    final AtomicLong nanos = new AtomicLong(1_000);
    final ProjectStore project = new ProjectStore(data, errors::add, this::error, nanos::get, TestJobs.timer());

    void minutes(long m) {
        nanos.addAndGet(java.time.Duration.ofMinutes(m).toNanos());
    }

    @Test
    void triageIsSavedWithTheRowAndComesBackAfterAReloadAndAnOlderRowLoadsAsNew() {
        ResultStore live = project.load();
        live.found("example.com", List.of("a.example.com", "b.example.com"));
        live.triage(List.of("a.example.com"), t -> new pro.hirdman.radar.model.Triage(
                pro.hirdman.radar.model.Triage.Status.DONE, "Checked by hand."));
        project.saveNow();
        assertTrue(strings.get(EXAMPLE).contains("\"triage\":\"DONE\""), strings.get(EXAMPLE));
        ResultStore again = new ProjectStore(data, errors::add, this::error, nanos::get, TestJobs.timer()).load();
        assertEquals(new pro.hirdman.radar.model.Triage(pro.hirdman.radar.model.Triage.Status.DONE, "Checked by hand."),
                again.host("a.example.com").orElseThrow().triage());
        assertEquals(pro.hirdman.radar.model.Triage.NONE, again.host("b.example.com").orElseThrow().triage());
        // A block written before triage existed.
        strings.put(EXAMPLE, strings.get(EXAMPLE).replaceAll(",\"triage\":\"DONE\"|,\"note\":\"Checked by hand.\"", ""));
        ResultStore older = new ProjectStore(data, errors::add, this::error, nanos::get, TestJobs.timer()).load();
        assertEquals(pro.hirdman.radar.model.Triage.NONE, older.host("a.example.com").orElseThrow().triage());
        assertEquals(List.of(), errors);
    }

    @AfterEach
    void tearDown() {
        project.close();
    }

    static void check(ResultStore s, String domain, String host) {
        s.apply(domain, new Check(false, host, 1, 2, 3, 4, 5, true, List.of()), Instant.EPOCH);
    }

    static ResultStore saved() {
        ResultStore s = new ResultStore();
        check(s, "example.com", "a.example.com");
        check(s, "other.org", "x.other.org");
        return s;
    }

    /** A block as 0.2 saved it: format 2, no header. */
    static String format2(ResultStore s, String domain) {
        String v3 = ResultsJson.write(domain == null ? s.all() : s.domain(domain));
        String v2 = v3.replace("{\"v\":3,\"header\":{},", "{\"v\":2,");
        assertFalse(v2.equals(v3));
        return v2;
    }

    @Test
    void domainsAreSavedInTheFormatOf03UnderItsOwnPrefix() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        project.tick();
        assertEquals(List.of("hirdman.radar.v3.domain.example.com"), written);
        assertTrue(strings.get(EXAMPLE).startsWith("{\"v\":3,"), strings.get(EXAMPLE));
    }

    @Test
    void theCardOfADomainIsSavedWithItsBlockAndComesBackWithTheRows() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        pro.hirdman.radar.model.DomainCard card = new pro.hirdman.radar.model.DomainCard(120L, 45L, "high", 612, 400);
        s.card("example.com", card);
        project.tick();
        assertTrue(strings.get(EXAMPLE).contains("\"card\":{\"emails\":120"), strings.get(EXAMPLE));
        ProjectStore again = new ProjectStore(data, errors::add, this::error, TestJobs.timer());
        ResultStore loaded = again.load();
        assertEquals(card, loaded.card("example.com").orElseThrow());
        assertEquals(List.of(), errors);
        again.close();
    }

    @Test
    void aBlockWhoseHeaderNamesAnotherDomainGivesNoCardAndNoHistory() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        s.card("example.com", new pro.hirdman.radar.model.DomainCard(120L, 45L, "high", 612, 400));
        s.recordCheck("example.com", java.time.Instant.parse("2026-11-01T10:00:00Z"));
        project.tick();
        strings.put(OTHER, strings.remove(EXAMPLE));
        ProjectStore again = new ProjectStore(data, errors::add, this::error, TestJobs.timer());
        ResultStore loaded = again.load();
        assertTrue(loaded.host("a.example.com").isPresent(), "the rows still load");
        assertTrue(loaded.card("example.com").isEmpty());
        assertTrue(loaded.history("example.com").isEmpty());
        assertTrue(loaded.card("other.org").isEmpty());
        assertTrue(loaded.history("other.org").isEmpty());
        again.close();
    }

    @Test
    void theHistoryOfADomainIsSavedInItsHeaderAndComesBack() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        s.recordCheck("example.com", java.time.Instant.parse("2026-11-01T10:00:00Z"));
        project.tick();
        assertTrue(strings.get(EXAMPLE).contains("\"history\":[{\"at\":\"2026-11-01T10:00:00Z\""), strings.get(EXAMPLE));
        ProjectStore again = new ProjectStore(data, errors::add, this::error, TestJobs.timer());
        ResultStore loaded = again.load();
        assertEquals(s.history("example.com"), loaded.history("example.com"));
        assertEquals(List.of(), errors);
        again.close();
    }

    @Test
    void domainKeysOf02AreMovedOnceAndThenDeleted() {
        ResultStore before = saved();
        strings.put(OLD_EXAMPLE, format2(before, "example.com"));
        strings.put(OLD_OTHER, format2(before, "other.org"));
        ResultStore s = project.load();
        assertEquals(Set.copyOf(before.all()), Set.copyOf(s.all()));
        assertEquals(Set.of(EXAMPLE, OTHER), strings.keySet());
        assertEquals(ResultsJson.write(before.domain("example.com")), strings.get(EXAMPLE));
        assertEquals(ResultsJson.write(before.domain("other.org")), strings.get(OTHER));
        assertEquals(List.of(), errors);
        // Deleted only after both new blocks were written.
        assertEquals(Set.of(EXAMPLE, OTHER), Set.copyOf(written.subList(0, 2)));
        assertEquals(Set.of("-" + OLD_EXAMPLE, "-" + OLD_OTHER), Set.copyOf(written.subList(2, 4)));

        written.clear();
        ProjectStore again = new ProjectStore(data, errors::add, this::error, TestJobs.timer());
        assertEquals(Set.copyOf(before.all()), Set.copyOf(again.load().all()));
        assertEquals(List.of(), written);
        again.close();
    }

    @Test
    void theKeyOf01StaysUntilEveryDomainIsWritten() {
        ResultStore before = saved();
        strings.put(OLD_EXAMPLE, format2(before, "example.com"));
        strings.put(LEGACY, format2(before, "other.org"));
        writeFailure = new IllegalStateException("disk full");
        failingKey = OTHER;
        project.load();
        assertTrue(strings.containsKey(EXAMPLE));
        assertFalse(strings.containsKey(OLD_EXAMPLE), "its own domain is saved");
        assertTrue(strings.containsKey(LEGACY));
        assertEquals(List.of("Hirdman Radar: results could not be saved"), errors);
        project.tick();
        assertTrue(strings.containsKey(LEGACY));
        writeFailure = null;
        project.tick();
        assertEquals(Set.of(EXAMPLE, OTHER), strings.keySet());
    }

    @Test
    void aKeyOf02GoesOnceItsOwnDomainIsWrittenWhateverHappensToOthers() {
        ResultStore before = saved();
        strings.put(OLD_EXAMPLE, format2(before, "example.com"));
        strings.put(OLD_OTHER, format2(before, "other.org"));
        writeFailure = new IllegalStateException("disk full");
        failingKey = OTHER;
        ResultStore s = project.load();
        assertFalse(strings.containsKey(OLD_EXAMPLE));
        assertTrue(strings.containsKey(OLD_OTHER));
        // Checked again in this version while Burp still refuses other.org.
        s.apply("example.com", new Check(false, "a.example.com", 9, 0, 0, 0, 0, true, List.of()), Instant.EPOCH.plusSeconds(60));
        project.tick();
        assertTrue(strings.containsKey(OLD_OTHER));

        ProjectStore reopened = new ProjectStore(data, errors::add, this::error, TestJobs.timer());
        assertEquals(s.host("a.example.com"), reopened.load().host("a.example.com"));
        reopened.close();
    }

    @Test
    void aBlockOf02ThatIsNotCleanIsKeptAsideUnderItsOldNameAndTheRestMoves() {
        String odd = "{\"v\":2,\"hosts\":[{\"host\":\"a.example.com\",\"domain\":\"example.com\",\"status\":\"CLEAN\"},"
                + "{\"host\":\"b.example.com\",\"domain\":\"example.com\",\"status\":\"PWNED\"}]}";
        strings.put(OLD_EXAMPLE, odd);
        ResultStore s = project.load();
        assertEquals(List.of("a.example.com"), s.all().stream().map(r -> r.host()).toList());
        assertEquals(odd, strings.get("hirdman.radar.unreadable.example.com"));
        assertEquals(Set.of(EXAMPLE, "hirdman.radar.unreadable.example.com"), strings.keySet());
        assertEquals(List.of("Hirdman Radar: skipped 1 saved rows that could not be read",
                "Hirdman Radar: the saved results are kept unchanged in this project as hirdman.radar.unreadable.example.com"),
                errors);
    }

    @Test
    void anOldBlockOfAnyKindAndSizeIsMovedAsideWhole() {
        String big = "{broken" + " ".repeat(ProjectStore.MAX_UNREADABLE_COPY);
        strings.put(OLD_EXAMPLE, big);
        strings.put(LEGACY, big);
        assertTrue(project.load().all().isEmpty());
        assertEquals(Map.of("hirdman.radar.unreadable.example.com", big, LEGACY + ".unreadable", big), strings);
    }

    @Test
    void anOldBlockBurpWillNotCopyAsideStaysInPlace() {
        String odd = "{\"v\":2,\"hosts\":[{\"host\":\"<b>\"}]}";
        strings.put(OLD_EXAMPLE, odd);
        writeFailure = new IllegalStateException("disk full");
        failingKey = "hirdman.radar.unreadable.example.com";
        project.load();
        assertEquals(Map.of(OLD_EXAMPLE, odd), strings);
        assertTrue(errors.contains("Hirdman Radar: unreadable saved results could not be kept aside as "
                + "hirdman.radar.unreadable.example.com"), errors.toString());
    }

    @Test
    void aSavedRowOf02ReadAfterTheNewBlockWins() {
        // Only an older plugin writes the old keys, so a block there was written after this plugin saved.
        ResultStore older = new ResultStore();
        older.found("example.com", List.of("a.example.com", "b.example.com"));
        strings.put(EXAMPLE, ResultsJson.write(older.domain("example.com")));
        ResultStore newer = new ResultStore();
        check(newer, "example.com", "a.example.com");
        strings.put(OLD_EXAMPLE, format2(newer, "example.com"));
        ResultStore s = project.load();
        assertEquals(newer.host("a.example.com"), s.host("a.example.com"));
        assertTrue(s.host("b.example.com").isPresent());
        assertEquals(ResultsJson.write(s.domain("example.com")), strings.get(EXAMPLE));
        assertFalse(strings.containsKey(OLD_EXAMPLE));
    }

    @Test
    void theMoveLeavesOtherKeysAlone() {
        strings.put(OLD_EXAMPLE, format2(saved(), "example.com"));
        strings.put("hirdman.radar.unreadable.other.org", "set aside by 0.2");
        strings.put(LEGACY + ".unreadable", "set aside by 0.1");
        strings.put("hirdman.radar.off", "not ours");
        project.load();
        assertEquals("set aside by 0.2", strings.get("hirdman.radar.unreadable.other.org"));
        assertEquals("set aside by 0.1", strings.get(LEGACY + ".unreadable"));
        assertEquals("not ours", strings.get("hirdman.radar.off"));
        assertEquals(List.of(EXAMPLE, "-" + OLD_EXAMPLE), written);
    }

    @Test
    void eachDomainIsSavedUnderItsOwnKey() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        check(s, "other.org", "x.other.org");
        project.tick();
        assertEquals(Set.of(EXAMPLE, OTHER), Set.copyOf(written));
        assertEquals(ResultsJson.write(s.domain("example.com")), strings.get(EXAMPLE));
        assertEquals(ResultsJson.write(s.domain("other.org")), strings.get(OTHER));
    }

    @Test
    void onlyChangedDomainsAreWrittenAgain() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        check(s, "other.org", "x.other.org");
        project.tick();
        written.clear();
        check(s, "example.com", "b.example.com");
        project.tick();
        assertEquals(List.of(EXAMPLE), written);
        project.tick();
        assertEquals(List.of(EXAMPLE), written);
    }

    @Test
    void aDomainWithoutRowsLosesItsKey() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        project.tick();
        s.remove(List.of("a.example.com"));
        project.tick();
        assertFalse(strings.containsKey(EXAMPLE));
    }

    @Test
    void loadsEveryDomainKey() {
        ResultStore before = saved();
        strings.put(EXAMPLE, ResultsJson.write(before.domain("example.com")));
        strings.put(OTHER, ResultsJson.write(before.domain("other.org")));
        strings.put("hirdman.radar.private", "unrelated");
        ResultStore s = project.load();
        assertEquals(Set.copyOf(before.all()), Set.copyOf(s.all()));
        assertEquals(List.of(), written);
        assertEquals(List.of(), errors);
    }

    @Test
    void theOldSingleKeyIsMovedToOneKeyPerDomain() {
        ResultStore before = saved();
        strings.put(LEGACY, format2(before, null));
        ResultStore s = project.load();
        assertEquals(before.all(), s.all());
        assertFalse(strings.containsKey(LEGACY));
        assertEquals(ResultsJson.write(before.domain("example.com")), strings.get(EXAMPLE));
        assertEquals(ResultsJson.write(before.domain("other.org")), strings.get(OTHER));
        assertEquals(List.of(), errors);
    }

    @Test
    void theOldKeyStaysWhenTheMoveFails() {
        strings.put(LEGACY, format2(saved(), null));
        writeFailure = new IllegalStateException("disk full");
        project.load();
        assertTrue(strings.containsKey(LEGACY));
        writeFailure = null;
        project.tick();
        assertFalse(strings.containsKey(LEGACY));
        assertTrue(strings.containsKey(EXAMPLE));
    }

    @Test
    void savedResultsThatCouldNotBeReadAreKeptAside() {
        String newer = "{\"v\":4,\"hosts\":[]}";
        strings.put(EXAMPLE, newer);
        ResultStore s = project.load();
        String aside = "hirdman.radar.v3.unreadable.example.com";
        assertEquals(newer, strings.get(aside));
        assertTrue(errors.contains("Hirdman Radar: the saved results are kept unchanged in this project as " + aside),
                errors.toString());
        check(s, "example.com", "a.example.com");
        project.tick();
        assertEquals(newer, strings.get(aside));
        assertTrue(strings.get(EXAMPLE).contains("a.example.com"));
    }

    @Test
    void theOldKeyIsKeptAsideUnderItsOldName() {
        String odd = "{\"v\":1,\"hosts\":[{\"host\":\"<b>\"}]}";
        strings.put(LEGACY, odd);
        project.load();
        assertEquals(odd, strings.get(LEGACY + ".unreadable"));
        assertFalse(strings.containsKey(LEGACY));
    }

    @Test
    void bigUnreadableDataIsNotCopied() {
        String big = "{broken" + " ".repeat(ProjectStore.MAX_UNREADABLE_COPY);
        strings.put(EXAMPLE, big);
        project.load();
        assertFalse(strings.containsKey("hirdman.radar.v3.unreadable.example.com"));
        assertEquals(List.of("Hirdman Radar: saved results could not be read, starting empty",
                "Hirdman Radar: the unreadable saved results of example.com are too large to keep a copy, they are replaced"
                        + " on the next save of that domain"), errors);
        assertEquals(List.of(), written);
    }

    @Test
    void aCleanLoadKeepsNoCopy() {
        strings.put(EXAMPLE, ResultsJson.write(saved().domain("example.com")));
        project.load();
        assertEquals(List.of(EXAMPLE), List.copyOf(strings.keySet()));
        assertEquals(List.of(), errors);
    }

    @Test
    void anEmptyProjectStartsEmpty() {
        assertTrue(project.load().all().isEmpty());
        assertEquals(List.of(), errors);
    }

    @Test
    void saveNowWritesAtOnce() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        project.saveNow();
        assertEquals(List.of(EXAMPLE), written);
    }

    @Test
    void saveNowGoesThroughTheTimerWhenItRuns() throws Exception {
        ResultStore s = project.load();
        project.start();
        check(s, "example.com", "a.example.com");
        project.saveNow();
        for (int i = 0; i < 200 && written.isEmpty(); i++) {
            Thread.sleep(10);
        }
        assertEquals(List.of(EXAMPLE), written);
    }

    @Test
    void closeSavesWhatIsPendingAndStopsTheTimer() {
        ResultStore s = project.load();
        project.start();
        assertTrue(project.running());
        check(s, "example.com", "a.example.com");
        project.close();
        assertFalse(project.running());
        assertFalse(TestJobs.timer().isShutdown(), "the timer is shared: unload shuts it down last");
        assertEquals(1, written.size());
        project.close();
        project.saveNow();
        assertEquals(1, written.size());
    }

    @Test
    void anOldKeyBurpWillNotDeleteIsLoggedAndTriedOnTheNextTick() {
        // The first tick runs inside load: a throw there would stop the plugin from starting.
        ResultStore before = saved();
        strings.put(LEGACY, format2(before, null));
        deleteFailure = new IllegalStateException("locked");
        assertEquals(before.all(), project.load().all());
        assertEquals(List.of("Hirdman Radar: results could not be saved"), errors);
        assertTrue(strings.containsKey(LEGACY));
        deleteFailure = null;
        project.tick();
        assertFalse(strings.containsKey(LEGACY));
    }

    @Test
    void aFailedSaveIsLoggedAndTriedAgain() {
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        writeFailure = new IllegalStateException("disk full");
        project.tick();
        assertEquals(List.of("Hirdman Radar: results could not be saved"), errors);
        assertEquals("disk full", causes.get(0).getMessage());
        writeFailure = null;
        project.tick();
        assertEquals(List.of(EXAMPLE), written);
    }

    @Test
    void periodIsThirtySeconds() {
        // A save writes only the domains that changed; finished jobs and unload save at once.
        assertEquals(30, ProjectStore.EVERY.toSeconds());
    }

    @Test
    void aSaveThatKeepsFailingIsLoggedOnceThenEveryTenMinutesAndItsEndOnce() {
        AtomicInteger changes = new AtomicInteger();
        project.addStateListener(changes::incrementAndGet);
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        writeFailure = new IllegalStateException("read-only project");
        assertFalse(project.savingFails());
        for (int i = 0; i < 12; i++) {
            project.tick();
            minutes(1);
        }
        assertTrue(project.savingFails());
        assertEquals(List.of("Hirdman Radar: results could not be saved",
                "Hirdman Radar: results could not be saved, still failing, 11 times"), errors);
        assertEquals(1, causes.size(), "one stack, not one a tick");
        int failing = changes.get();
        writeFailure = null;
        project.tick();
        project.tick();
        assertFalse(project.savingFails());
        assertEquals("Hirdman Radar: results are saved again", errors.get(2));
        assertEquals(3, errors.size());
        assertEquals(failing + 1, changes.get(), "the tab hears that saving works again");
        assertEquals(List.of(EXAMPLE), written);
    }

    @Test
    void whileAJobRunsADomainIsWrittenAtMostEveryFiveMinutes() {
        AtomicBoolean busy = new AtomicBoolean(true);
        project.throttleWhile(busy::get);
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        project.tick();
        assertEquals(List.of(EXAMPLE), written, "the first write of a domain is not held back");
        check(s, "example.com", "b.example.com");
        check(s, "other.org", "x.other.org");
        project.tick();
        assertEquals(List.of(EXAMPLE, OTHER), written, "only a domain written in the last 5 minutes waits");
        minutes(4);
        check(s, "example.com", "c.example.com");
        project.tick();
        assertEquals(2, written.size());
        minutes(1);
        project.tick();
        assertEquals(List.of(EXAMPLE, OTHER, EXAMPLE), written);
        assertEquals(ResultsJson.write(s.domain("example.com")), strings.get(EXAMPLE));
        // Without a job every tick writes again.
        busy.set(false);
        check(s, "example.com", "d.example.com");
        project.tick();
        assertEquals(4, written.size());
    }

    @Test
    void whileAJobRunsTwoHundredChangedRowsAreWrittenAtOnce() {
        project.throttleWhile(() -> true);
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        project.tick();
        written.clear();
        for (int i = 0; i < ProjectStore.BUSY_ROWS - 1; i++) {
            check(s, "example.com", "h" + i + ".example.com");
        }
        project.tick();
        assertEquals(List.of(), written);
        check(s, "example.com", "last.example.com");
        project.tick();
        assertEquals(List.of(EXAMPLE), written);
        assertEquals(ResultsJson.write(s.domain("example.com")), strings.get(EXAMPLE));
    }

    @Test
    void aFinishedJobAndUnloadWriteEverythingAtOnceWhileAnotherJobRuns() {
        project.throttleWhile(() -> true);
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        project.tick();
        check(s, "example.com", "b.example.com");
        project.tick();
        assertEquals(1, written.size());
        project.saveNow();
        assertEquals(List.of(EXAMPLE, EXAMPLE), written);
        check(s, "example.com", "c.example.com");
        project.close();
        assertEquals(3, written.size());
        assertEquals(ResultsJson.write(s.domain("example.com")), strings.get(EXAMPLE));
    }

    @Test
    void aTriageChangeIsWrittenAtOnceWhileAJobRunsAndOtherDomainsStillWait() {
        project.throttleWhile(() -> true);
        ResultStore s = project.load();
        check(s, "example.com", "a.example.com");
        check(s, "other.org", "a.other.org");
        project.tick();
        check(s, "example.com", "b.example.com");
        check(s, "other.org", "b.other.org");
        project.tick();
        assertEquals(Set.of(EXAMPLE, OTHER), Set.copyOf(written));
        assertEquals(2, written.size(), "both wait during the job");
        s.triage(List.of("a.example.com"), t -> new pro.hirdman.radar.model.Triage(
                pro.hirdman.radar.model.Triage.Status.DONE, "Checked by hand."));
        assertEquals(3, written.size(), "the triage does not wait five minutes");
        assertEquals(EXAMPLE, written.get(2));
        assertTrue(strings.get(EXAMPLE).contains("\"triage\":\"DONE\""), strings.get(EXAMPLE));
        project.tick();
        assertEquals(3, written.size(), "the job's other domain keeps its pace");
    }

    @Test
    void theLimitsDuringAJobAreFiveMinutesAndTwoHundredRows() {
        assertEquals(5, ProjectStore.BUSY_EVERY.toMinutes());
        assertEquals(200, ProjectStore.BUSY_ROWS);
    }

    /** Starts a background load into {@code live} that waits at its first read until {@link #readGate} opens. */
    CountDownLatch loadHeldBack(ResultStore live) throws InterruptedException {
        readGate = new CountDownLatch(1);
        CountDownLatch loaded = new CountDownLatch(1);
        project.loadInBackground(live, loaded::countDown);
        assertTrue(reading.await(5, TimeUnit.SECONDS));
        return loaded;
    }

    @Test
    void aJobThatFinishesBeforeTheLoadKeepsItsRowsAndTheSavedOnesJoinThem() throws Exception {
        ResultStore before = new ResultStore();
        check(before, "example.com", "a.example.com");
        before.found("example.com", List.of("b.example.com"));
        check(before, "other.org", "x.other.org");
        strings.put(EXAMPLE, ResultsJson.write(before.domain("example.com")));
        strings.put(OTHER, ResultsJson.write(before.domain("other.org")));
        String otherBlock = strings.get(OTHER);
        ResultStore live = new ResultStore();
        CountDownLatch loaded = loadHeldBack(live);
        assertTrue(project.loading());
        // A job checks a.example.com again and finishes while the saved results are still being read.
        live.apply("example.com", new Check(false, "a.example.com", 9, 0, 0, 0, 0, true, List.of()), Instant.EPOCH.plusSeconds(60));
        project.tick();
        project.saveNow();
        assertEquals(List.of(), written, "nothing is saved before the load is done: it would write the domain without its rows");
        readGate.countDown();
        assertTrue(loaded.await(5, TimeUnit.SECONDS));
        assertFalse(project.loading());
        assertEquals(9, live.host("a.example.com").orElseThrow().work(), "the newer row in memory wins");
        assertTrue(live.host("b.example.com").isPresent(), "the saved rows join it");
        assertEquals(before.host("x.other.org"), live.host("x.other.org"));
        assertEquals(List.of(EXAMPLE), written, "the domain the job changed is saved, merged");
        assertEquals(ResultsJson.write(live.domain("example.com")), strings.get(EXAMPLE));
        assertEquals(otherBlock, strings.get(OTHER));
        assertEquals("hirdman-radar-load", readerThread);
        assertEquals(List.of(), errors);
    }

    @Test
    void aSavedRowWhoseHostMovedToAnotherDomainMeanwhileIsSavedWithoutIt() throws Exception {
        ResultStore before = new ResultStore();
        check(before, "example.com", "a.example.com");
        check(before, "example.com", "b.example.com");
        strings.put(EXAMPLE, ResultsJson.write(before.domain("example.com")));
        ResultStore live = new ResultStore();
        CountDownLatch loaded = loadHeldBack(live);
        live.found("a.example.com", List.of("a.example.com"));
        readGate.countDown();
        assertTrue(loaded.await(5, TimeUnit.SECONDS));
        assertEquals("a.example.com", live.host("a.example.com").orElseThrow().domain());
        assertEquals(ResultsJson.write(live.domain("example.com")), strings.get(EXAMPLE));
        assertFalse(strings.get(EXAMPLE).contains("\"a.example.com\""), "a reload would bring the old row back");
    }

    @Test
    void aLoadThatFailsIsReportedUnblocksAndNeverOverwritesWhatItDidNotRead() throws Exception {
        strings.put(EXAMPLE, ResultsJson.write(saved().domain("example.com")));
        String kept = strings.get(EXAMPLE);
        keysFailure = new IllegalStateException("Burp broke");
        keysFailuresLeft = 1;
        AtomicInteger heard = new AtomicInteger();
        project.addStateListener(heard::incrementAndGet);
        ResultStore live = new ResultStore();
        CountDownLatch loaded = new CountDownLatch(1);
        project.loadInBackground(live, loaded::countDown);
        assertTrue(loaded.await(5, TimeUnit.SECONDS), "a failed load does not leave the plugin waiting");
        assertFalse(project.loading());
        assertTrue(project.loadFailed());
        assertTrue(heard.get() > 0, "the tab hears it");
        assertEquals(List.of("Hirdman Radar: saved results could not be loaded"), errors);
        assertEquals("Burp broke", causes.get(0).getMessage());
        check(live, "example.com", "a.example.com");
        check(live, "new.net", "a.new.net");
        project.tick();
        assertEquals(List.of("hirdman.radar.v3.domain.new.net"), written);
        assertEquals(kept, strings.get(EXAMPLE));
        assertTrue(project.savingFails());
        assertEquals("Hirdman Radar: results could not be saved", errors.get(1));
        int before = reads.get();
        project.tick();
        project.tick();
        assertEquals(before, reads.get(), "a refused domain is not read again on every tick");
    }

    /** Loads into a new store with a load that fails; returns the store once the plugin is unblocked. */
    ResultStore failedLoad() throws InterruptedException {
        ResultStore live = new ResultStore();
        CountDownLatch loaded = new CountDownLatch(1);
        project.loadInBackground(live, loaded::countDown);
        assertTrue(loaded.await(5, TimeUnit.SECONDS));
        assertTrue(project.loadFailed());
        return live;
    }

    @Test
    void afterAFailedLoadADomainWithOnlyItsOldKeyIsNotWrittenEither() throws Exception {
        // A fresh block beside the 0.2 key would lose to it on the next open, and the move would then delete the newer row.
        String old = format2(saved(), "example.com");
        strings.put(OLD_EXAMPLE, old);
        failingRead = OLD_EXAMPLE;
        ResultStore live = failedLoad();
        check(live, "example.com", "a.example.com");
        check(live, "new.net", "a.new.net");
        project.tick();
        assertEquals(List.of("hirdman.radar.v3.domain.new.net"), written);
        assertEquals(old, strings.get(OLD_EXAMPLE));
        assertTrue(project.savingFails(), "the tab says results are not being saved");
    }

    @Test
    void afterAFailedLoadTheKeyOf01HoldsBackEveryDomain() throws Exception {
        strings.put(LEGACY, format2(saved(), null));
        failingRead = LEGACY;
        ResultStore live = failedLoad();
        check(live, "new.net", "a.new.net");
        project.tick();
        assertEquals(List.of(), written);
        assertTrue(project.savingFails());
    }

    @Test
    void afterAFailedLoadWithoutAListOfKeysNothingIsWritten() throws Exception {
        keysFailure = new IllegalStateException("Burp broke");
        ResultStore live = failedLoad();
        check(live, "new.net", "a.new.net");
        project.tick();
        assertEquals(List.of(), written);
        assertTrue(project.savingFails());
    }

    @Test
    void aStoreListenerThatThrowsOnTheLoadedRowsDoesNotLeaveThePluginLoading() throws Exception {
        strings.put(EXAMPLE, ResultsJson.write(saved().domain("example.com")));
        String kept = strings.get(EXAMPLE);
        ResultStore live = new ResultStore();
        AtomicBoolean thrown = new AtomicBoolean();
        live.addListener(() -> {
            if (!thrown.getAndSet(true)) {
                throw new IllegalStateException("table broke");
            }
        });
        CountDownLatch loaded = new CountDownLatch(1);
        project.loadInBackground(live, loaded::countDown);
        assertTrue(loaded.await(5, TimeUnit.SECONDS), "jobs and traffic are unblocked");
        assertFalse(project.loading());
        assertTrue(project.loadFailed(), "the rows may be incomplete, so the saved ones are not overwritten");
        assertEquals("Hirdman Radar: saved results could not be loaded", errors.get(0));
        check(live, "example.com", "b.example.com");
        project.tick();
        assertEquals(kept, strings.get(EXAMPLE));
    }

    @Test
    void aStoreListenerThatThrowsAnErrorOnTheLoadedRowsDoesNotLeaveThePluginLoading() throws Exception {
        strings.put(EXAMPLE, ResultsJson.write(saved().domain("example.com")));
        String kept = strings.get(EXAMPLE);
        ResultStore live = new ResultStore();
        AtomicBoolean thrown = new AtomicBoolean();
        live.addListener(() -> {
            if (!thrown.getAndSet(true)) {
                throw new StackOverflowError("table broke");
            }
        });
        CountDownLatch loaded = new CountDownLatch(1);
        project.loadInBackground(live, loaded::countDown);
        assertTrue(loaded.await(5, TimeUnit.SECONDS), "jobs and traffic are unblocked");
        assertFalse(project.loading());
        assertTrue(project.loadFailed());
        assertEquals("Hirdman Radar: saved results could not be loaded", errors.get(0));
        project.tick();
        assertEquals(kept, strings.get(EXAMPLE));
    }

    @Test
    void aLoadThatFinishesOnceUnloadHasBegunStartsNothing() throws Exception {
        strings.put(EXAMPLE, ResultsJson.write(saved().domain("example.com")));
        ResultStore live = new ResultStore();
        CountDownLatch loaded = loadHeldBack(live);
        // The first unload step: from here on no job or traffic check may start.
        project.unloading();
        readGate.countDown();
        assertTrue(waitForNoLoader());
        assertEquals(1, loaded.getCount(), "no job starts during unload");
        assertTrue(live.host("a.example.com").isPresent(), "the rows are in, for the final save");
    }

    @Test
    void theMovedDomainsAreMarkedBeforeSavingIsAllowed() throws Exception {
        // A tick between the end of the load and marking the moved domains would delete a 0.2 key before its new block exists.
        strings.put(OLD_EXAMPLE, format2(saved(), "example.com"));
        ResultStore live = new ResultStore();
        AtomicBoolean dirtyWhenLoaded = new AtomicBoolean();
        live.addListener(() -> dirtyWhenLoaded.set(project.pending().contains("example.com")));
        CountDownLatch loaded = new CountDownLatch(1);
        project.loadInBackground(live, loaded::countDown);
        assertTrue(loaded.await(5, TimeUnit.SECONDS));
        assertTrue(dirtyWhenLoaded.get(), "marked in the same step that takes the rows in");
        assertEquals(List.of(EXAMPLE, "-" + OLD_EXAMPLE), written);
    }

    @Test
    void unloadDuringTheLoadSavesNothingHalfReadAndStopsTheLoader() throws Exception {
        strings.put(EXAMPLE, ResultsJson.write(saved().domain("example.com")));
        String kept = strings.get(EXAMPLE);
        ResultStore live = new ResultStore();
        CountDownLatch loaded = loadHeldBack(live);
        check(live, "example.com", "a.example.com");
        project.close(java.time.Duration.ofMillis(50));
        assertEquals(List.of("Hirdman Radar: unloaded before the saved results were read, changes since the project "
                + "opened are not saved"), errors);
        readGate.countDown();
        assertTrue(waitForNoLoader(), "the loader ends");
        assertEquals(1, loaded.getCount(), "an unloaded plugin starts nothing");
        assertEquals(List.of(), written);
        assertEquals(kept, strings.get(EXAMPLE));
    }

    @Test
    void unloadWaitsForALoadAboutToFinishAndSavesTheMergedRows() throws Exception {
        strings.put(EXAMPLE, ResultsJson.write(saved().domain("example.com")));
        ResultStore live = new ResultStore();
        CountDownLatch loaded = loadHeldBack(live);
        live.found("example.com", List.of("new.example.com"));
        Thread unload = new Thread(() -> project.close(java.time.Duration.ofSeconds(10)));
        unload.start();
        Thread.sleep(50);
        readGate.countDown();
        unload.join(5_000);
        assertFalse(unload.isAlive());
        assertEquals(1, loaded.getCount(), "nothing starts while unloading");
        assertEquals(List.of(EXAMPLE), written);
        assertEquals(ResultsJson.write(live.domain("example.com")), strings.get(EXAMPLE));
        assertEquals(2, live.domain("example.com").size());
        assertEquals(List.of(), errors);
    }

    @Test
    void theStoreIsLoadingFromTheStartOfABackgroundLoad() throws Exception {
        ResultStore live = new ResultStore();
        assertFalse(project.loading());
        loadHeldBack(live);
        assertTrue(project.loading());
        assertNotEquals(Thread.currentThread().getName(), readerThread);
        readGate.countDown();
    }

    static boolean waitForNoLoader() throws InterruptedException {
        for (int i = 0; i < 500; i++) {
            if (Thread.getAllStackTraces().keySet().stream().noneMatch(t -> t.getName().equals("hirdman-radar-load"))) {
                return true;
            }
            Thread.sleep(10);
        }
        return false;
    }
}
