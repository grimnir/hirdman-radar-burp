package pro.hirdman.radar.burp;

import java.time.Duration;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

/**
 * A failure of work on a timer, which fails again on every run while its cause lasts: the first failure goes to the log with
 * its stack, then one line every {@link #REPEAT} while it lasts, and one line when the work succeeds again. Thread-safe.
 */
final class RepeatedFailure {

    static final Duration REPEAT = Duration.ofMinutes(10);

    private final String failed;
    private final String recovered;
    private final Consumer<String> lines;
    private final BiConsumer<String, Throwable> failures;
    private final LongSupplier nanoTime;
    /** Failures since the work last succeeded. */
    private int count;
    private long loggedAt;

    RepeatedFailure(String failed, String recovered, Consumer<String> lines, BiConsumer<String, Throwable> failures,
            LongSupplier nanoTime) {
        this.failed = failed;
        this.recovered = recovered;
        this.lines = lines;
        this.failures = failures;
        this.nanoTime = nanoTime;
    }

    /** Notes a failure; true when the work was fine until now. */
    synchronized boolean failed(Throwable cause) {
        long now = nanoTime.getAsLong();
        count++;
        if (count == 1) {
            loggedAt = now;
            failures.accept(failed, cause);
            return true;
        }
        if (now - loggedAt >= REPEAT.toNanos()) {
            loggedAt = now;
            lines.accept(failed + ", still failing, " + count + " times");
        }
        return false;
    }

    /** Notes a success; true when the work was failing until now. */
    synchronized boolean worked() {
        if (count == 0) {
            return false;
        }
        count = 0;
        lines.accept(recovered);
        return true;
    }

    synchronized boolean failing() {
        return count > 0;
    }
}
