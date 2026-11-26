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

    private final Clock clock;
    private @Nullable URI server;
    private @Nullable Meta meta;
    private @Nullable Instant at;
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

    /** The last answer from {@code s} if it is less than an hour old; a clock set back makes it old. */
    public synchronized Optional<Meta> fresh(URI s) {
        Instant when = at;
        if (when == null) {
            return Optional.empty();
        }
        Duration age = Duration.between(when, clock.instant());
        return age.isNegative() || age.compareTo(MAX_AGE) >= 0 ? Optional.empty() : lastFor(s);
    }

    public void addListener(Consumer<Meta> onMeta) {
        listeners.add((s, m) -> onMeta.accept(m));
    }

    /** Also gets the server the answer came from. */
    public void addServerListener(BiConsumer<URI, Meta> onMeta) {
        listeners.add(onMeta);
    }
}
