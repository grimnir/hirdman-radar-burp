package pro.hirdman.radar.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

/** The edges of the limits the client and its helpers apply to what the server sends. */
class LimitsTest {

    static RadarClient answering(int status, String body) {
        return new RadarClient(ConnectionSettings.of("https://scan.hirdman.pro"), (m, u, h, b, t) -> new Reply(status, Map.of(), body));
    }

    @Test
    void onlyTwoHundredToTwoNinetyNineIsSuccess() throws Exception {
        assertEquals(50, answering(200, ResponsesTest.META).meta().limits().maxHosts());
        assertEquals(50, answering(299, ResponsesTest.META).meta().limits().maxHosts());
        for (int status : new int[] {199, 300}) {
            ApiException e = assertThrows(ApiException.class, () -> answering(status, ResponsesTest.META).meta());
            assertEquals(ApiException.Kind.HTTP, e.kind(), "status " + status);
        }
    }

    @Test
    void anAnswerOfExactlyTheBodyCapIsRead() throws Exception {
        String meta = ResponsesTest.META.strip();
        String body = meta + " ".repeat(Transport.MAX_BODY - meta.length());
        assertEquals(Transport.MAX_BODY, body.length());
        assertEquals(50, answering(200, body).meta().limits().maxHosts());
    }

    @Test
    void anErrorBodyOfExactlyTheCapStillGivesItsMessage() {
        String start = "{\"error\":\"";
        String end = "\"}";
        // The message is cut to one short line, so the padding is spaces that fold away.
        String body = start + "bad" + " ".repeat(64 * 1024 - start.length() - end.length() - 3) + end;
        assertEquals(64 * 1024, body.length());
        assertEquals("bad", ApiException.http(new Reply(400, Map.of(), body)).serverMessage());
        assertNull(ApiException.http(new Reply(400, Map.of(), body + " ")).serverMessage());
    }

    @Test
    void noBodyGivesNoMessage() {
        ApiException e = ApiException.http(new Reply(502, Map.of(), ""));
        assertNull(e.serverMessage());
        assertEquals("HTTP 502", e.getMessage());
        assertEquals("HTTP 400: bad", ApiException.http(new Reply(400, Map.of(), "{\"error\":\"bad\"}")).getMessage());
    }

    @Test
    void oneLineEndsWithoutAGapOrASplitPair() {
        String a = "a".repeat(Json.MAX_TEXT - 1);
        assertEquals(a, Json.oneLine(a + " bcd"));
        assertEquals(a, Json.oneLine(a + "😀"));
        assertEquals(a + "b", Json.oneLine(a + "b"));
    }

    @Test
    void theHourlyLimitWarningIsRecognized() {
        assertTrue(new ServerEvent.ServiceWarning(ServerEvent.ServiceWarning.HOURLY_LIMIT, "m").hourlyLimit());
        assertFalse(new ServerEvent.ServiceWarning("other", "m").hourlyLimit());
    }
}
