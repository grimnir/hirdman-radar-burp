package pro.hirdman.radar.burp;

import static pro.hirdman.radar.jobs.StatusText.count;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Risk;

/**
 * Colours Proxy history items of hosts with High or Medium risk and notes their counts, from the table in memory only.
 * The user's own colour stays; the note is added after any notes already there.
 */
public final class ProxyHighlight implements ProxyResponseHandler {

    static final String NOTE = "Hirdman Radar: ";

    private final ResultStore store;
    private final CachedFlag enabled;
    private final BiConsumer<String, Throwable> error;
    private final BiFunction<InterceptedResponse, Annotations, ProxyResponseReceivedAction> received;
    private final Function<InterceptedResponse, ProxyResponseToBeSentAction> toBeSent;
    private final AtomicBoolean logged = new AtomicBoolean();

    public ProxyHighlight(ResultStore store, BooleanSupplier enabled, BiConsumer<String, Throwable> error) {
        this(store, enabled, error, ProxyResponseReceivedAction::continueWith, ProxyResponseToBeSentAction::continueWith);
    }

    /** The pass-through factories work only inside Burp, so tests hand in their own. */
    ProxyHighlight(ResultStore store, BooleanSupplier enabled, BiConsumer<String, Throwable> error,
            BiFunction<InterceptedResponse, Annotations, ProxyResponseReceivedAction> received,
            Function<InterceptedResponse, ProxyResponseToBeSentAction> toBeSent) {
        this.store = store;
        this.enabled = new CachedFlag(enabled, Duration.ofSeconds(1));
        this.error = error;
        this.received = received;
        this.toBeSent = toBeSent;
    }

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
        Annotations annotations = response.annotations();
        try {
            if (enabled.get()) {
                annotations = annotate(annotations, store.peek(response.initiatingRequest().httpService().host()));
            }
        } catch (RuntimeException e) {
            // Burp's own thread: never throw back, and log only the first failure.
            if (!logged.getAndSet(true)) {
                error.accept("Hirdman Radar: Proxy highlight skipped a response", e);
            }
        }
        return received.apply(response, annotations);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
        return toBeSent.apply(response);
    }

    /** What a host's row adds to an item's annotations; {@code color} is null where the user's own colour stays. */
    record Mark(String notes, @Nullable HighlightColor color) {
    }

    /** The annotations the row asks for, or null when the item needs nothing: low risk, unknown host, note already there. */
    static @Nullable Mark mark(Annotations a, Optional<HostResult> row) {
        Risk risk = row.map(HostResult::risk).orElse(Risk.NONE);
        if (risk != Risk.HIGH && risk != Risk.MEDIUM) {
            return null;
        }
        String notes = a.notes();
        if (notes != null && notes.contains(NOTE)) {
            return null;
        }
        String note = note(row.get());
        return new Mark(notes == null || notes.isBlank() ? note : notes + "; " + note,
                a.hasHighlightColor() ? null : color(risk));
    }

    /** Red for High, orange for Medium. */
    static HighlightColor color(Risk risk) {
        return risk == Risk.HIGH ? HighlightColor.RED : HighlightColor.ORANGE;
    }

    private static Annotations annotate(Annotations a, Optional<HostResult> row) {
        Mark mark = mark(a, row);
        if (mark == null) {
            return a;
        }
        Annotations out = a.withNotes(mark.notes());
        return mark.color() == null ? out : out.withHighlightColor(mark.color());
    }

    /** Changes the item's own annotations in place, as Burp's history gives them. */
    static void apply(Annotations a, Mark mark) {
        a.setNotes(mark.notes());
        if (mark.color() != null) {
            a.setHighlightColor(mark.color());
        }
    }

    /** "Hirdman Radar: High risk, 12 infostealer records, 3 work email records": counts that are zero are left out. */
    static String note(HostResult r) {
        List<String> parts = new ArrayList<>();
        parts.add(r.risk().label() + " risk");
        parts.addAll(counts(r));
        return NOTE + String.join(", ", parts);
    }

    /** The host's non-zero counts in the words of the table's columns, shared by every note the plugin writes. */
    static List<String> counts(HostResult r) {
        List<String> parts = new ArrayList<>();
        if (r.stealer() > 0) {
            parts.add(count(r.stealer(), "infostealer record"));
        }
        if (r.work() > 0) {
            parts.add(count(r.work(), "work email record"));
        }
        if (r.personal() > 0) {
            parts.add(count(r.personal(), "host login record"));
        }
        return parts;
    }
}
