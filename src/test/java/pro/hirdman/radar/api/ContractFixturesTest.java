package pro.hirdman.radar.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class ContractFixturesTest {

    static final String DOC = """
            # Title
            ## `GET /api/v1/meta`
            ```json
            {"contact": "someone@corp.example", "notes": ["write to a@b.org"]}
            ```
            Text.
            ```bash
            curl https://example.com
            ```
            ### Other
            ```json
            {"events": […]}
            ```
            ```json
            {"a": 1}
            ```
            ```json
            {"b": 2}
            ```
            """;

    @Test
    void jsonBlocksBecomeFixturesNamedByTheirHeading() {
        ContractFixtures.Extracted x = ContractFixtures.extract(DOC);
        assertEquals(List.of("get-api-v1-meta", "other-2", "other-3"),
                x.fixtures().stream().map(ContractFixtures.Fixture::name).toList());
        assertEquals(List.of("other (document line 11)"), x.skipped());
    }

    @Test
    void emailsAreReplacedAndCounted() {
        ContractFixtures.Extracted x = ContractFixtures.extract(DOC);
        assertEquals("{\"contact\":\"user@example.com\",\"notes\":[\"write to user@example.com\"]}",
                x.fixtures().get(0).json().toString());
        assertEquals(2, x.emails());
    }

    @Test
    void anythingElseThatLooksRealStopsTheRun() {
        for (String value : new String[] {"203.0.113.7", "0123456789abcdef0123456789abcdef", "api_key: abc", "shop.customer.net"}) {
            String doc = "## H\n```json\n{\"v\": \"" + value + "\"}\n```\n";
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> ContractFixtures.extract(doc), value);
            assertTrue(e.getMessage().contains("fixture h"), e.getMessage());
        }
    }

    @Test
    void theHashIsSha256OfTheText() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", ContractFixtures.sha256("abc"));
    }
}
