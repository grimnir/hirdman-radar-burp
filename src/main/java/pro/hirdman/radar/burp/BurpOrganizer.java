package pro.hirdman.radar.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.organizer.OrganizerItem;
import burp.api.montoya.organizer.OrganizerItemFilter;
import burp.api.montoya.organizer.OrganizerItemStatus;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.HostResult;

/**
 * Copies login pages Burp already holds (site map first, then proxy history) to Organizer with a counts-only note, unless
 * Organizer already holds one with the radar's note. Nothing is sent to any host. Walks Burp's stores, so call it off the EDT.
 */
public final class BurpOrganizer {

    /** Missing pages named in the event log line; the rest are counted. */
    static final int LISTED = 5;
    /** What every note the radar writes starts with. */
    static final String NOTE_MARK = "Hirdman Radar:";

    private final LoginLookup lookup;
    private final Function<OrganizerItemFilter, List<OrganizerItem>> items;
    private final Consumer<HttpRequestResponse> organizer;

    /** {@code unloading} turns true at unload: the walks end at the next item and nothing more is sent. */
    public BurpOrganizer(MontoyaApi api, BooleanSupplier unloading) {
        this(new LoginLookup(api, unloading), api.organizer()::items, api.organizer()::sendToOrganizer);
    }

    /** Burp's factories work only inside Burp, so tests pass their own. */
    BurpOrganizer(LoginLookup lookup, Function<OrganizerItemFilter, List<OrganizerItem>> items,
            Consumer<HttpRequestResponse> organizer) {
        this.lookup = lookup;
        this.items = items;
        this.organizer = organizer;
    }

    /** Sends the login page of each row that has one and returns the event log line. */
    public String send(List<HostResult> rows) {
        Map<String, HostResult> byHost = LoginLookup.withLogin(rows);
        if (byHost.isEmpty()) {
            return "Hirdman Radar: none of the selected hosts has a login page";
        }
        Map<String, Set<OrganizerItemStatus>> already = alreadyThere(byHost);
        Map<String, HostResult> todo = new LinkedHashMap<>(byHost);
        todo.keySet().removeAll(already.keySet());
        Map<String, HttpRequestResponse> found = lookup.find(todo.values());
        List<String> missing = new ArrayList<>();
        int sent = 0;
        for (Map.Entry<String, HostResult> e : todo.entrySet()) {
            if (lookup.stopped()) {
                break;
            }
            HttpRequestResponse item = found.get(e.getKey());
            if (item == null) {
                // byHost holds only rows with a login page.
                missing.add(e.getValue().host() + Objects.requireNonNull(e.getValue().login()).path());
                continue;
            }
            // A note the user left on the item stays in front of the radar's.
            Annotations annotations = item.annotations();
            String userNote = annotations.notes() == null ? "" : annotations.notes().strip();
            String note = note(e.getValue());
            organizer.accept(item.withAnnotations(annotations.withNotes(userNote.isEmpty() ? note : userNote + " | " + note)));
            sent++;
        }
        String line = "Hirdman Radar: sent " + StatusText.count(sent, "login page") + " to Organizer" + alreadyText(already);
        if (missing.isEmpty()) {
            return line;
        }
        String listed = String.join(", ", missing.subList(0, Math.min(LISTED, missing.size())));
        return line + ". Burp has no stored response for " + listed
                + (missing.size() > LISTED ? " and " + (missing.size() - LISTED) + " more" : "");
    }

    /**
     * One Organizer call for all hosts: the hosts that hold an item with the radar's note under their login page, each with
     * the statuses of those items in the order found. A failed read gives none, so the send goes on as before.
     */
    private Map<String, Set<OrganizerItemStatus>> alreadyThere(Map<String, HostResult> byHost) {
        List<OrganizerItem> held;
        try {
            held = items.apply(item -> !lookup.stopped() && ours(item, byHost) != null);
        } catch (RuntimeException e) {
            return Map.of();
        }
        Map<String, Set<OrganizerItemStatus>> out = new LinkedHashMap<>();
        for (OrganizerItem item : held) {
            HostResult row = ours(item, byHost);
            if (row != null) {
                out.computeIfAbsent(LoginLookup.key(row), k -> new LinkedHashSet<>()).add(item.status());
            }
        }
        return out;
    }

    /** The selected row an item belongs to: it carries the radar's note and lies under the row's login page. */
    private static @Nullable HostResult ours(OrganizerItem item, Map<String, HostResult> byHost) {
        String notes = item.annotations().notes();
        return notes != null && notes.contains(NOTE_MARK) ? LoginLookup.rowAt(item.request().url(), byHost) : null;
    }

    private static String alreadyText(Map<String, Set<OrganizerItemStatus>> already) {
        if (already.isEmpty()) {
            return "";
        }
        Set<OrganizerItemStatus> statuses = new LinkedHashSet<>();
        already.values().forEach(statuses::addAll);
        statuses.remove(OrganizerItemStatus.UNKNOWN);
        return ". " + (already.size() == 1 ? "1 was" : already.size() + " were") + " in Organizer already"
                + (statuses.isEmpty() ? "" : " (" + statuses.stream().map(OrganizerItemStatus::displayName).collect(Collectors.joining(", ")) + ")");
    }

    /** Counts only, in the words of the Proxy history note: what the radar knows about the host. */
    static String note(HostResult r) {
        if (!r.checked()) {
            return NOTE_MARK + " not checked for leaks yet";
        }
        List<String> counts = ProxyHighlight.counts(r);
        return counts.isEmpty() ? NOTE_MARK + " no leaks known for this host"
                : NOTE_MARK + " " + String.join(", ", counts) + "; prioritise auth testing";
    }
}
