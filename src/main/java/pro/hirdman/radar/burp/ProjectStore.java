package pro.hirdman.radar.burp;

import burp.api.montoya.persistence.PersistedObject;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.Threads;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.ResultsJson;

/**
 * Results in the Burp project file (counts only), one key per domain in the format of 0.3. The saved results load in the
 * background; nothing is saved before they are in. Changed domains are saved every 30 s, at once by {@link #saveNow}, and once
 * more on unload; while a job runs, a domain is saved at most every {@link #BUSY_EVERY} or after {@link #BUSY_ROWS} changed
 * rows. Results saved by 0.1 and 0.2 are moved to the new keys once.
 */
public final class ProjectStore {

    static final String DOMAIN_PREFIX = "hirdman.radar.v3.domain.";
    static final String UNREADABLE_PREFIX = "hirdman.radar.v3.unreadable.";
    /** The single key of 0.1; read only to move it. */
    static final String OLD_KEY = "hirdman.radar.results";
    static final String OLD_UNREADABLE_KEY = OLD_KEY + ".unreadable";
    /** The per-domain keys of 0.2; read only to move them. */
    static final String OLD_DOMAIN_PREFIX = "hirdman.radar.domain.";
    static final String OLD_UNREADABLE_PREFIX = "hirdman.radar.unreadable.";
    /** The 0.1 key held every domain, so it waits for all of them. */
    private static final String EVERY_DOMAIN = "";
    static final Duration EVERY = Duration.ofSeconds(30);
    /**
     * A long job changes a domain every few seconds, and each save writes the whole domain again; Burp may keep every old
     * value in the project file. A crash loses at most this much of a running job's rows.
     */
    static final Duration BUSY_EVERY = Duration.ofMinutes(5);
    static final int BUSY_ROWS = 200;
    /** How long unload waits for a load still running, unless told otherwise. */
    static final Duration LOAD_WAIT = Duration.ofSeconds(2);
    /** Unreadable data past this size is not copied aside: a hostile project would double in size. */
    static final int MAX_UNREADABLE_COPY = 1024 * 1024;

    private final PersistedObject data;
    private final Consumer<String> errors;
    private final BiConsumer<String, Throwable> failures;
    private final Set<String> dirty = ConcurrentHashMap.newKeySet();
    /** Row changes of each domain since it was last written. */
    private final Map<String, Integer> changes = new ConcurrentHashMap<>();
    /** When each domain was last written, by {@link #nanoTime}. */
    private final Map<String, Long> writtenAt = new ConcurrentHashMap<>();
    /** Domains with a triage change: written on the next save even while a job runs. */
    private final Set<String> urgent = ConcurrentHashMap.newKeySet();
    private final LongSupplier nanoTime;
    private volatile BooleanSupplier busy = () -> false;
    private @Nullable ResultStore store;
    private volatile boolean loading;
    private volatile boolean loadFailed;
    /** Unload has begun: a load that finishes now starts nothing. */
    private volatile boolean closing;
    /** Unload is done: a load still running stops and saves nothing. */
    private volatile boolean closed;
    private @Nullable Thread loader;
    /** Taken with {@link #closing}: once unload has begun, the load's {@code onLoaded} never starts. */
    private final Object startLock = new Object();
    /**
     * After a failed load, the keys the project held then; a domain any of them may hold is not written. Null: the keys could
     * not be listed either, so no domain is written.
     */
    private @Nullable Set<String> unreadKeys;
    /**
     * Old keys read by the move, each with the domain whose new block must be saved before the key goes; {@link #EVERY_DOMAIN}
     * for the key of 0.1.
     */
    private final Map<String, String> moved = new ConcurrentHashMap<>();
    /** The plugin's shared timer; this store never shuts it down. */
    private final ScheduledExecutorService timer;
    /** Guarded by this: the periodic save, null until {@link #start}. */
    private @Nullable ScheduledFuture<?> ticks;
    /** Guarded by this: unload has stopped the timer and saves the rest itself. */
    private boolean stopped;
    private final RepeatedFailure saveFailure;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    /**
     * {@code errors} takes notes about saved data, {@code failures} unexpected exceptions with their stack. Saves run on
     * {@code timer}, the plugin's shared one.
     */
    public ProjectStore(PersistedObject data, Consumer<String> errors, BiConsumer<String, Throwable> failures,
            ScheduledExecutorService timer) {
        this(data, errors, failures, System::nanoTime, timer);
    }

    ProjectStore(PersistedObject data, Consumer<String> errors, BiConsumer<String, Throwable> failures, LongSupplier nanoTime,
            ScheduledExecutorService timer) {
        this.data = data;
        this.timer = timer;
        this.errors = errors;
        this.failures = failures;
        this.nanoTime = nanoTime;
        this.saveFailure = new RepeatedFailure("Hirdman Radar: results could not be saved",
                "Hirdman Radar: results are saved again", errors, failures, nanoTime);
    }

    /** While {@code jobRunning} says so, the timer writes a domain at most every {@link #BUSY_EVERY} or {@link #BUSY_ROWS}. */
    public void throttleWhile(BooleanSupplier jobRunning) {
        this.busy = jobRunning;
    }

    /** Hears when the load ends and when saving starts or stops failing; on the thread that loaded or saved. */
    public void addStateListener(Runnable onChange) {
        listeners.add(onChange);
    }

    /** Whether the last save failed: Burp would not write the project, so results are not kept there. */
    public boolean savingFails() {
        return saveFailure.failing();
    }

    /** Reads the saved results here and now into a new store, watched for changes from then on. */
    public ResultStore load() {
        ResultStore live = new ResultStore();
        watch(live);
        loadNow();
        return live;
    }

    /**
     * Reads the saved results into {@code live} on a thread of its own, then runs {@code onLoaded} there, also when the load
     * failed; not after unload. Until then nothing is saved: a save would write a domain without its saved rows.
     */
    public void loadInBackground(ResultStore live, Runnable onLoaded) {
        watch(live);
        Thread t = Threads.daemon("hirdman-radar-load").newThread(() -> {
            try {
                loadNow();
            } finally {
                // Whatever happened, the plugin must not stay blocked; unless unload has begun.
                synchronized (startLock) {
                    if (!closing) {
                        onLoaded.run();
                    }
                }
            }
        });
        synchronized (this) {
            loader = t;
        }
        t.start();
    }

    /** Whether the saved results are still being read. */
    public boolean loading() {
        return loading;
    }

    /** Whether reading the saved results failed; they stay in the project, unread and not overwritten. */
    public boolean loadFailed() {
        return loadFailed;
    }

    /** From here on, changes to {@code live} are saved, once the load is done. */
    private synchronized void watch(ResultStore live) {
        store = live;
        loading = true;
        live.addDomainListener(domains -> {
            for (String d : domains) {
                changes.merge(d, 1, Integer::sum);
                dirty.add(d);
            }
        });
        // A triage is the user's own work, typed in by hand: it does not wait for the job's pace.
        live.addTriageListener(domains -> {
            urgent.addAll(domains);
            soon(this::tick);
        });
    }

    /**
     * Reads every saved block into a store of its own, then puts those rows under the rows the live store got meanwhile: a
     * host checked while the load ran keeps its newer row. Data it could not read is kept aside first. Never throws.
     */
    void loadNow() {
        ResultStore loaded = new ResultStore();
        boolean failed = false;
        try {
            if (!read(loaded)) {
                return;
            }
        } catch (RuntimeException | Error e) {
            if (closed) {
                return;
            }
            failures.accept("Hirdman Radar: saved results could not be loaded", e);
            failed = true;
        }
        synchronized (this) {
            ResultStore live = store;
            if (closed || live == null) {
                return;
            }
            if (!failed) {
                try {
                    // Marked before saving is allowed: an old key goes only once its domain's new block is written.
                    if (!moved.isEmpty()) {
                        dirty.addAll(loaded.domains());
                    }
                    live.restore(loaded.all());
                    live.restoreCards(loaded.cards());
                    live.restoreHistories(loaded.histories());
                } catch (RuntimeException | Error e) {
                    // A listener failed: the rows may be in only in part, so treat it as a failed load.
                    failures.accept("Hirdman Radar: saved results could not be loaded", e);
                    failed = true;
                }
            }
            if (failed) {
                // No old key may go, and no block the load did not take in may be overwritten.
                moved.clear();
                unreadKeys = keysNow();
                loadFailed = true;
            }
            loading = false;
        }
        // Changes made while loading are saved now, with the saved rows under them.
        saveAll();
        listeners.forEach(Runnable::run);
    }

    private @Nullable Set<String> keysNow() {
        try {
            return Set.copyOf(data.stringKeys());
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** After a failed load, whether a saved block the load did not take in may hold the rows of {@code domain}. */
    private boolean unread(String domain) {
        if (!loadFailed) {
            return false;
        }
        Set<String> keys = unreadKeys;
        return keys == null || keys.contains(DOMAIN_PREFIX + domain) || keys.contains(OLD_DOMAIN_PREFIX + domain)
                || keys.contains(OLD_KEY);
    }

    /** Domains waiting to be saved; for tests. */
    Set<String> pending() {
        return Set.copyOf(dirty);
    }

    /** Reads the saved blocks and moves those of 0.1 and 0.2; false when unload stopped it. */
    private boolean read(ResultStore store) {
        List<String> keys = List.copyOf(data.stringKeys());
        for (String key : keys) {
            if (closed) {
                return false;
            }
            if (key.startsWith(DOMAIN_PREFIX)) {
                String domain = key.substring(DOMAIN_PREFIX.length());
                String saved = data.getString(key);
                if (!readClean(store, saved, domain)) {
                    if (saved.length() > MAX_UNREADABLE_COPY) {
                        errors.accept("Hirdman Radar: the unreadable saved results of " + domain
                                + " are too large to keep a copy, they are replaced on the next save of that domain");
                    } else {
                        keepAside(UNREADABLE_PREFIX + domain, saved);
                    }
                }
            }
        }
        // Read last: this plugin never writes these, and each goes once its domain is saved in the new format, so one still
        // here was written by an older plugin after the blocks above.
        for (String key : keys) {
            if (closed) {
                return false;
            }
            if (key.startsWith(OLD_DOMAIN_PREFIX)) {
                String domain = key.substring(OLD_DOMAIN_PREFIX.length());
                move(store, key, OLD_UNREADABLE_PREFIX + domain, domain);
            }
        }
        move(store, OLD_KEY, OLD_UNREADABLE_KEY, EVERY_DOMAIN);
        return !closed;
    }

    /** Reads one old block into the store; its key is deleted once the new block of {@code domain} is written. */
    private void move(ResultStore store, String key, String asideKey, String domain) {
        String saved = data.getString(key);
        if (saved == null) {
            return;
        }
        // The old key goes away after the move, so a copy of any size does not grow the project.
        if (readClean(store, saved, null) || keepAside(asideKey, saved)) {
            moved.put(key, domain);
        }
    }

    /**
     * Reads one saved block into the store; false when some of it could not be read, as {@code errors} heard. The header is
     * taken only when it names {@code domain}, the domain of the block's key; null for an old key.
     */
    private boolean readClean(ResultStore store, String saved, @Nullable String domain) {
        AtomicBoolean unclean = new AtomicBoolean();
        ResultsJson.readInto(store, saved, e -> {
            unclean.set(true);
            errors.accept(e);
        }, domain);
        return !unclean.get();
    }

    /** Whether a domain is written during a job: its first write, then every {@link #BUSY_EVERY} or {@link #BUSY_ROWS}. */
    private boolean due(String domain, long now) {
        Long at = writtenAt.get(domain);
        return at == null || now - at >= BUSY_EVERY.toNanos() || changes.getOrDefault(domain, 0) >= BUSY_ROWS;
    }

    /** Copies saved data the plugin could not read in full to {@code asideKey}; false when Burp would not write it. */
    private boolean keepAside(String asideKey, String saved) {
        try {
            data.setString(asideKey, saved);
        } catch (RuntimeException e) {
            failures.accept("Hirdman Radar: unreadable saved results could not be kept aside as " + asideKey, e);
            return false;
        }
        errors.accept("Hirdman Radar: the saved results are kept unchanged in this project as " + asideKey);
        return true;
    }

    /** Saves every {@link #EVERY} on the shared timer; a tick logs a failed save itself. */
    public synchronized void start() {
        if (ticks == null && !stopped) {
            try {
                ticks = timer.scheduleWithFixedDelay(this::tick, EVERY.toMillis(), EVERY.toMillis(), TimeUnit.MILLISECONDS);
            } catch (RejectedExecutionException e) {
                // Unloading: the shared timer is shut down.
            }
        }
    }

    synchronized boolean running() {
        return ticks != null && !ticks.isDone();
    }

    /** Saves what changed without waiting for the timer, as when a job finishes; on the timer's thread once it runs. */
    public void saveNow() {
        soon(this::saveAll);
    }

    /** Runs {@code save} now: on the timer's thread once it runs, in place before. */
    private void soon(Runnable save) {
        synchronized (this) {
            if (stopped) {
                // Unload saves what is left itself.
                return;
            }
            if (ticks != null) {
                try {
                    timer.execute(save);
                } catch (RejectedExecutionException e) {
                    // Unloading: the shared timer is shut down, and unload saves.
                }
                return;
            }
        }
        save.run();
    }

    /**
     * The first step of unload: a load that ends from now on starts no job or traffic check. When this returns, a start
     * already begun has finished.
     */
    public void unloading() {
        synchronized (startLock) {
            closing = true;
        }
    }

    /** Extension unload: stops the timer and saves what is left. */
    public void close() {
        close(LOAD_WAIT);
    }

    /**
     * Extension unload: stops the timer, waits up to {@code wait} for a load still running, and saves what is left. A load
     * that did not finish stops at its next key, and nothing is saved: the rows it had not read would be overwritten.
     */
    public void close(Duration wait) {
        unloading();
        Thread t;
        synchronized (this) {
            stopped = true;
            if (ticks != null) {
                ticks.cancel(false);
            }
            t = loader;
        }
        if (t != null && t != Thread.currentThread()) {
            try {
                t.join(Math.max(1, wait.toMillis()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        synchronized (this) {
            closed = true;
            if (loading && !dirty.isEmpty()) {
                errors.accept("Hirdman Radar: unloaded before the saved results were read, changes since the project opened "
                        + "are not saved");
            }
        }
        saveAll();
    }

    /** One timer tick: while a job runs, a domain written lately waits. */
    void tick() {
        save(busy.getAsBoolean());
    }

    private void saveAll() {
        save(false);
    }

    /** Writes each changed domain; a failed save is logged and tried on the next tick. Nothing is written while loading. */
    private synchronized void save(boolean throttled) {
        ResultStore store = this.store;
        if (store == null || loading) {
            return;
        }
        RuntimeException failure = null;
        long now = nanoTime.getAsLong();
        for (String domain : List.copyOf(dirty)) {
            if (throttled && !due(domain, now) && !urgent.contains(domain)) {
                continue;
            }
            urgent.remove(domain);
            dirty.remove(domain);
            changes.remove(domain);
            writtenAt.put(domain, now);
            try {
                String key = DOMAIN_PREFIX + domain;
                if (unread(domain)) {
                    throw new IllegalStateException("the saved results of " + domain + " could not be loaded, so they are not "
                            + "overwritten");
                }
                // On the shared timer: this may wait on the ResultStore lock during a big import merge, which delays the other
                // timers but is not I/O.
                List<HostResult> rows = store.domain(domain);
                if (rows.isEmpty()) {
                    data.deleteString(key);
                } else {
                    data.setString(key, ResultsJson.write(rows, store.card(domain).orElse(null), store.history(domain)));
                }
            } catch (RuntimeException e) {
                // Tried again on the next tick, job or not.
                dirty.add(domain);
                writtenAt.remove(domain);
                if (failure == null) {
                    failure = e;
                }
            }
        }
        // A domain still dirty failed to save; the key of 0.1 waits until no domain failed.
        boolean allSaved = failure == null;
        for (Map.Entry<String, String> old : List.copyOf(moved.entrySet())) {
            String domain = old.getValue();
            if (domain.equals(EVERY_DOMAIN) ? !allSaved : dirty.contains(domain)) {
                continue;
            }
            try {
                data.deleteString(old.getKey());
                moved.remove(old.getKey());
            } catch (RuntimeException e) {
                if (failure == null) {
                    failure = e;
                }
            }
        }
        // Burp refusing every save (a read-only project, a full disk) would otherwise log a stack every 30 s.
        if (failure != null ? saveFailure.failed(failure) : saveFailure.worked()) {
            listeners.forEach(Runnable::run);
        }
    }
}
