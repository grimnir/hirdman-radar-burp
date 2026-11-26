package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.persistence.PersistedObject;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.ResultsJson;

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

    final PersistedObject data = fake(PersistedObject.class, (m, a) -> switch (m) {
        case "getString" -> strings.get((String) a[0]);
        case "stringKeys" -> Set.copyOf(strings.keySet());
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
    final ProjectStore project = new ProjectStore(data, errors::add, this::error, nanos::get);

    void minutes(long m) {
        nanos.addAndGet(java.time.Duration.ofMinutes(m).toNanos());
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
        ProjectStore again = new ProjectStore(data, errors::add, this::error);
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

        ProjectStore reopened = new ProjectStore(data, errors::add, this::error);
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
    void theLimitsDuringAJobAreFiveMinutesAndTwoHundredRows() {
        assertEquals(5, ProjectStore.BUSY_EVERY.toMinutes());
        assertEquals(200, ProjectStore.BUSY_ROWS);
    }
}
