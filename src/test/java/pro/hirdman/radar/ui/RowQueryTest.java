package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;
import pro.hirdman.radar.model.LoginPage.Kind;

class RowQueryTest {

    static HostResult row(String host, HostStatus status, int stealer, int work, String... breachDates) {
        List<BreachSource> sources = java.util.Arrays.stream(breachDates).map(d -> new BreachSource("S", d, 1)).toList();
        return new HostResult(host, "example.com", status, stealer, work, 0, 0, List.of(), Instant.EPOCH, sources);
    }

    static HostResult checked(String host, int stealer, int work, String... breachDates) {
        return row(host, HostStatus.CHECKED, stealer, work, breachDates);
    }

    static boolean match(String query, HostResult r) {
        return match(query, r, true);
    }

    static boolean match(String query, HostResult r, boolean inScope) {
        RowQuery q = RowQuery.parse(query);
        assertNull(q.error(), query);
        return q.matches(r, inScope);
    }

    final HostResult vpn = checked("vpn.example.com", 12, 3, "2024-03", "2025-06-01");
    final HostResult mail = checked("mail.example.org", 0, 10, "2019");
    final HostResult dev = checked("dev-vpn.example.com", 0, 0);

    @Test
    void anEmptyOrBlankQueryKeepsEveryRow() {
        for (String text : new String[] {null, "", "   ", "\t", " ", "　 "}) {
            RowQuery q = RowQuery.parse(text);
            assertTrue(q.isEmpty(), String.valueOf(text));
            assertNull(q.error());
            assertTrue(q.matches(vpn, true));
        }
    }

    @Test
    void plainTextIsASubstringOfTheHostName() {
        assertTrue(match("vpn", vpn));
        assertTrue(match("vpn", dev));
        assertFalse(match("vpn", mail));
        assertTrue(match("example.org", mail));
        assertTrue(match("n.exa", vpn));
    }

    @Test
    void hostTokenIsTheSameAsPlainText() {
        assertTrue(match("host:vpn", vpn));
        assertTrue(match("host:vpn", dev));
        assertFalse(match("host:vpn", mail));
        assertFalse(match("host:mail", vpn));
    }

    @Test
    void stealerComparesTheInfostealerCount() {
        assertTrue(match("stealer>0", vpn));
        assertFalse(match("stealer>0", mail));
        assertTrue(match("stealer>=12", vpn));
        assertFalse(match("stealer>12", vpn));
        assertTrue(match("stealer<13", vpn));
        assertFalse(match("stealer<12", vpn));
        assertTrue(match("stealer<=12", vpn));
        assertTrue(match("stealer=12", vpn));
        assertFalse(match("stealer=11", vpn));
        assertTrue(match("stealer=0", mail));
    }

    @Test
    void workComparesTheWorkCount() {
        assertTrue(match("work>=10", mail));
        assertFalse(match("work>=10", vpn));
        assertTrue(match("work>2", vpn));
        assertTrue(match("work<=3", vpn));
        assertTrue(match("work<4", vpn));
        assertTrue(match("work=3", vpn));
        assertFalse(match("work=10", vpn));
    }

    @Test
    void aHostThatWasNotCheckedHasNoCountsToCompare() {
        for (HostStatus s : new HostStatus[] {HostStatus.FOUND, HostStatus.NOT_CHECKED}) {
            HostResult r = row("new.example.com", s, 0, 0);
            assertFalse(match("stealer=0", r), s.name());
            assertFalse(match("stealer<5", r), s.name());
            assertFalse(match("work<=0", r), s.name());
        }
        assertTrue(match("stealer=0", row("clean.example.com", HostStatus.CLEAN, 0, 0)));
    }

    @Test
    void scopeIsInOrOut() {
        assertTrue(match("scope:in", vpn, true));
        assertFalse(match("scope:in", vpn, false));
        assertTrue(match("scope:out", vpn, false));
        assertFalse(match("scope:out", vpn, true));
    }

    @Test
    void loginAnyKeepsHostsWithALoginPageSeen() {
        assertFalse(match("login:any", vpn));
        assertTrue(match("login:any", vpn.withLogin(new LoginPage(Kind.PASSWORD_FORM, "Password form", "/"))));
    }

    @Test
    void statusFailedKeepsHostsWhoseCheckFailed() {
        assertTrue(match("status:failed", row("x.example.com", HostStatus.NOT_CHECKED, 0, 0)));
        assertFalse(match("status:failed", vpn));
        assertFalse(match("status:failed", row("x.example.com", HostStatus.FOUND, 0, 0)));
    }

    @Test
    void typeRemoteKeepsTheServersTopPriority() {
        assertTrue(match("type:remote", vpn.withPriority(3)));
        assertFalse(match("type:remote", vpn.withPriority(2)));
        assertFalse(match("type:remote", vpn));
    }

    @Test
    void breachComparesTheYearOfTheLatestBreach() {
        assertTrue(match("breach>=2025", vpn));
        assertTrue(match("breach>2024", vpn));
        assertFalse(match("breach>2025", vpn));
        assertTrue(match("breach=2025", vpn));
        assertTrue(match("breach<=2025", vpn));
        assertTrue(match("breach<2026", vpn));
        assertFalse(match("breach<2025", vpn));
        assertTrue(match("breach<2020", mail));
        assertFalse(match("breach>=2025", mail));
    }

    @Test
    void aHostWithoutADatedBreachMatchesNoBreachComparison() {
        assertFalse(match("breach>=1990", dev));
        assertFalse(match("breach<2100", dev));
        assertFalse(match("breach=2024", checked("x.example.com", 1, 0, "not a date")));
        assertTrue(match("breach>=2024", checked("x.example.com", 1, 0, "bad", "2024-02")));
    }

    @Test
    void tokensAreAnded() {
        assertTrue(match("vpn stealer>0 work>=3 scope:in breach>=2025", vpn));
        assertFalse(match("vpn stealer>0 work>=4", vpn));
        assertFalse(match("vpn stealer>0 scope:out", vpn, true));
        assertTrue(match("host:vpn host:example", vpn));
        assertFalse(match("host:vpn host:org", vpn));
        assertTrue(match("stealer>=5 stealer<=20", vpn));
        assertFalse(match("stealer>=13 stealer<=20", vpn));
    }

    @Test
    void caseDoesNotMatter() {
        assertTrue(match("VPN", vpn));
        assertTrue(match("Host:VPN", vpn));
        assertTrue(match("HOST:Example.COM", vpn));
        assertTrue(match("Stealer>0 WORK>=3 Scope:IN LOGIN:ANY", vpn.withLogin(new LoginPage(Kind.HTTP_AUTH, "HTTP Basic sign-in", "/"))));
        assertTrue(match("STATUS:Failed", row("x.example.com", HostStatus.NOT_CHECKED, 0, 0)));
        assertTrue(match("Type:Remote", vpn.withPriority(3)));
        assertTrue(match("BREACH>=2025", vpn));
        // The Turkish dotless i must not change the match.
        assertTrue(match("VPN", checked("vpn.example.com", 1, 1)));
    }

    @Test
    void anyRunOfWhitespaceSeparatesTokens() {
        assertTrue(match("  vpn   stealer>0\t\twork>=3  ", vpn));
        assertTrue(match("vpn stealer>0", vpn));
        assertTrue(match("vpn　stealer>0 work>=3", vpn));
        assertTrue(match("vpn\nstealer>0", vpn));
        assertFalse(match("vpn   mail", vpn));
    }

    @Test
    void unicodeTextIsJustText() {
        HostResult idn = checked("bücher.example.com", 1, 0);
        assertTrue(match("bücher", idn));
        assertTrue(match("BÜCHER", idn));
        assertTrue(match("host:bü", idn));
        assertFalse(match("😀", idn));
        assertFalse(match("例え", idn));
        // A full-width colon is not a colon: the word is plain text and matches no host.
        RowQuery wide = RowQuery.parse("host：vpn");
        assertNull(wide.error());
        assertFalse(wide.matches(vpn, true));
    }

    @Test
    void badInputIsAnErrorThatKeepsEveryRowAndNeverThrows() {
        String[] bad = {"stealer>", ">5", "stealer>abc", "stealer>1.5", "stealer>-1", "stealer>99999999999", "stealer>=>5",
                "stealer=>5", "stealer==5", "stealer!=5", "foo:bar", "foo>3", "host:", ":vpn", "scope:", "scope:maybe",
                "scope:in:out", "login:none", "login:", "status:ok", "status:found", "type:mail", "type:", "breach>=25",
                "breach>=20255", "breach>=abcd", "breach>=", "breach:2025", "stealer:5", "personal>0", "vpn foo:bar",
                "stealer>１", "work>=١٢", "scope:in scope:", "=5", "<", "a>b"};
        for (String text : bad) {
            RowQuery q = RowQuery.parse(text);
            assertNotNull(q.error(), text);
            assertFalse(q.error().isEmpty(), text);
            assertTrue(q.matches(vpn, true), text);
            assertTrue(q.matches(mail, false), text);
            assertTrue(q.isEmpty(), text);
        }
    }

    @Test
    void theErrorNamesTheTokenThatIsWrong() {
        assertEquals("Unknown search term \"foo:bar\".", RowQuery.parse("vpn foo:bar").error());
        assertEquals("Not a number: \"stealer>abc\".", RowQuery.parse("stealer>abc").error());
        assertEquals("Unknown search term \"login:none\".", RowQuery.parse("login:none").error());
    }

    @Test
    void aVeryLongQueryIsRefusedNotParsed() {
        String long1 = "vpn ".repeat(200);
        assertNotNull(RowQuery.parse(long1).error());
        assertNull(RowQuery.parse("vpn ".repeat(10)).error());
    }

    @Test
    void parsingNeverThrowsOnOddCharacters() {
        for (String text : new String[] {"\0", "\ud800", "\udc00x", "stealer>\0", "host:\ud83d", "%s%d", "(", "[a-z]+", ".*", "\\",
                "stealer>0\u0000work>1"}) {
            RowQuery q = RowQuery.parse(text);
            q.matches(vpn, true);
        }
    }
}
