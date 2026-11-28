package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;

/**
 * Texts that clients keep outside the plugin: the published Bambda filter, saved Intruder attacks, Organizer filters.
 * Changing one needs a release note, so these tests fail first.
 */
class SavedTextsTest {

    private static final Path DOC = Path.of("docs", "proxy-filter.bambda.md");

    private static HostResult row(String severity, int stealer, int work, int personal) {
        ResultStore store = new ResultStore();
        store.apply("example.com", new Check(false, "vpn.example.com", work, personal, 0, 0, stealer, true,
                List.of(new Finding("k", severity, "tentative", "n", "d", "b", "r"))), Instant.EPOCH);
        return store.host("vpn.example.com").orElseThrow();
    }

    private static List<String> containsArguments(String text) {
        Matcher m = Pattern.compile("contains\\(\"([^\"]+)\"\\)").matcher(text);
        List<String> out = new ArrayList<>();
        while (m.find()) {
            out.add(m.group(1));
        }
        return out;
    }

    @Test
    void theBambdaFilterMatchesTheNotesOfHighAndMediumHosts() throws IOException {
        String doc = Files.readString(DOC);
        List<String> arguments = containsArguments(doc);
        // The snippet and the library file both carry the filter.
        assertEquals(2, arguments.size(), arguments.toString());
        String high = ProxyHighlight.note(row("high", 12, 3, 0));
        String medium = ProxyHighlight.note(row("medium", 0, 0, 1));
        for (String argument : arguments) {
            assertTrue(high.contains(argument), argument + " in " + high);
            assertTrue(medium.contains(argument), argument + " in " + medium);
        }
        assertTrue(doc.contains("\"" + "Hirdman Radar: High\""), "the High-only hint");
        assertTrue(high.contains("Hirdman Radar: High"));
        assertFalse(medium.contains("Hirdman Radar: High"));
    }

    @Test
    void theProxyNoteFormatIsFrozen() {
        assertEquals("Hirdman Radar: High risk, 12 infostealer records, 3 work email records, 1 host login record",
                ProxyHighlight.note(row("high", 12, 3, 1)));
        assertEquals("Hirdman Radar: Medium risk, 1 host login record", ProxyHighlight.note(row("medium", 0, 0, 1)));
        assertEquals("Hirdman Radar: ", ProxyHighlight.NOTE);
    }

    @Test
    void theOrganizerNotePrefixIsFrozen() {
        assertEquals("Hirdman Radar:", BurpOrganizer.NOTE_MARK);
        assertTrue(ProxyHighlight.NOTE.startsWith(BurpOrganizer.NOTE_MARK));
    }

    @Test
    void theIntruderSourcesKeepTheirNames() {
        List<String> names = RadarPayloads.all(List::of, h -> true, p -> null, () -> null).stream()
                .map(RadarPayloads::displayName).toList();
        assertEquals(List.of("Hirdman Radar hosts: all", "Hirdman Radar hosts: with leaks", "Hirdman Radar hosts: in scope"), names);
    }
}
