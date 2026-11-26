package pro.hirdman.radar.jobs;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.Meta;

/**
 * Remembers the last /meta answer, for which server and when. A job asks again when the server changed or the answer
 * is an hour old, so limits the server lowers reach the plugin within the hour.
 */
public final class MetaGate {

    static final Duration MAX_AGE = Duration.ofHours(1);
    /** After a failed refresh the old answer serves this long before a job asks again. */
    static final Duration RETRY_FAILED = Duration.ofMinutes(5);

    private final Clock clock;
    private @Nullable URI server;
    private @Nullable Meta meta;
    private @Nullable Instant at;
    /** Set after a failed refresh: until then the old answer counts as fresh. */
    private @Nullable Instant keepUntil;
    private final List<BiConsumer<URI, Meta>> listeners = new CopyOnWriteArrayList<>();

    public MetaGate() {
        this(Clock.systemUTC());
    }

    MetaGate(Clock clock) {
        this.clock = clock;
    }

    public synchronized boolean needsCheck(URI s) {
        return fresh(s).isEmpty();
    }

    public void passed(URI s, Meta m) {
        synchronized (this) {
            server = s;
            meta = m;
            at = clock.instant();
            keepUntil = null;
        }
        listeners.forEach(l -> l.accept(s, m));
    }

    public synchronized Optional<Meta> last() {
        return Optional.ofNullable(meta);
    }

    /** The last answer when it came from {@code s}, read at once with its server. */
    public synchronized Optional<Meta> lastFor(URI s) {
        return s.equals(server) ? Optional.ofNullable(meta) : Optional.empty();
    }

    /**
     * The last answer from {@code s} if it is less than an hour old, or kept after a failed refresh; a clock set back
     * makes it old.
     */
    public synchronized Optional<Meta> fresh(URI s) {
        Instant when = at;
        if (when == null) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        Duration age = Duration.between(when, now);
        boolean kept = keepUntil != null && now.isBefore(keepUntil) && !now.isBefore(when);
        return kept || (!age.isNegative() && age.compareTo(MAX_AGE) < 0) ? lastFor(s) : Optional.empty();
    }

    /** A refresh of the answer from {@code s} failed: the old one serves a few more minutes, so jobs do not each ask. */
    public synchronized void refreshFailed(URI s) {
        if (s.equals(server) && meta != null) {
            keepUntil = clock.instant().plus(RETRY_FAILED);
        }
    }

    public void addListener(Consumer<Meta> onMeta) {
        listeners.add((s, m) -> onMeta.accept(m));
    }

    /** Also gets the server the answer came from. */
    public void addServerListener(BiConsumer<URI, Meta> onMeta) {
        listeners.add(onMeta);
    }
}
