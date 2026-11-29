package pro.hirdman.radar.export;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.api.ServerEvent.Finding;
import pro.hirdman.radar.model.DomainHistory;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostResult.Previous;
import pro.hirdman.radar.model.HostStatus;

class ResultsSummaryTest {

    static final Instant NOW = Instant.parse("2026-11-17T21:30:00Z");

    static Finding f(String severity) {
        return new Finding("k", severity, "tentative", "N", "", "", "");
    }

    static HostResult checked(String host, String severity, int stealer, int work, int personal, long db, String date) {
        return new HostResult(host, "example.com", HostStatus.CHECKED, stealer, work, personal, db, List.of(f(severity)), NOW,
                date == null ? List.of() : List.of(new BreachSource("S", date, 1)));
    }

    final List<HostResult> rows = List.of(
            checked("mail.example.com", "medium", 0, 0, 5, 0, null),
            new HostResult("dev.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), NOW),
            checked("vpn.example.com", "high", 12, 3, 40, 7, "2024-03"),
            new HostResult("old.example.com", "example.com", HostStatus.NOT_CHECKED, 0, 0, 0, 0, List.of(), NOW));

    @Test
    void summaryListsTheHostsWithLeaksForAReport() {
        assertEquals("""
                ## Hirdman Radar: example.com

                4 hosts, 2 with leaks, 1 failed. Hirdman Radar summary, 2026-11-17 (UTC). Checks run 2026-11-17 (UTC).

                | Host | Risk | Infostealer | Work | Host logins | DB records | Latest breach |
                |---|---|---|---|---|---|---|
                | vpn.example.com | High | 12 | 3 | 40 | 7 | 2024-03 |
                | mail.example.com | Medium | 0 | 0 | 5 | 0 |  |

                Host logins are credentials for a site on the host, whoever they belong to: for a public service, its users.

                Top sources: S (2024-03): 1 host, 1 record. One record may count for several hosts.

                Counts only: no accounts, passwords, raw records or dumps. Partial check: about a third of a full \
                HIRDMAN review. A full review shows which accounts and devices are affected and whether the passwords still \
                work.

                Latest scan of example.com and its subdomains: https://scan.hirdman.pro/?domain=example.com
                """, ResultsSummary.markdown("example.com", rows, "https://scan.hirdman.pro", NOW));
    }

    @Test
    void aHistoryOfTwoChecksAddsOneTrendLine() {
        DomainHistory h = DomainHistory.EMPTY.with(new DomainHistory.Entry(NOW.minusSeconds(86400L * 90), 4, 1, 0, 4, 0, 1, 20))
                .with(new DomainHistory.Entry(NOW, 4, 2, 1, 12, 3, 5, 49));
        String md = ResultsSummary.markdown("example.com", rows, null, NOW, h);
        assertTrue(md.contains("\nTrend over 2 checks, 2026-08-19 to 2026-11-17 (UTC): Infostealer 4 \u2192 12, Work 0 \u2192 3, "
                + "Host logins 1 \u2192 5, DB records 20 \u2192 49.\n"), md);
        assertEquals(1, md.split("Trend over", -1).length - 1);
        assertFalse(ResultsSummary.markdown("example.com", rows, null, NOW).contains("Trend over"));
        assertFalse(ResultsSummary.markdown("example.com", rows, null, NOW,
                DomainHistory.EMPTY.with(h.entries().get(1))).contains("Trend over"));
    }

    @Test
    void sourceNamesFromTheServerAreEscapedForMarkdown() {
        HostResult odd = new HostResult("a.example.com", "example.com", HostStatus.CHECKED, 1, 0, 0, 0, List.of(f("low")), NOW,
                List.of(new BreachSource("<b>X</b> [l](http://evil.example.net)", null, 1)));
        String md = ResultsSummary.markdown("example.com", List.of(odd), null, NOW);
        assertTrue(md.contains("Top sources: \\<b\\>X\\</b\\> \\[l\\]\\(http:\\/\\/evil.example.net\\): 1 host, 1 record."), md);
    }

    @Test
    void bareUrlsAndAddressesInServerTextAreDefusedAgainstAutolinks() {
        String e = Markdown.escape("see http://evil.example.net/x and WWW.evil.example.net or a@evil.example.net");
        assertFalse(e.contains("http://"), e);
        assertFalse(e.toLowerCase(java.util.Locale.ROOT).contains("www."), e);
        assertFalse(e.contains("a@"), e);
        assertEquals("plain text 12", Markdown.escape("plain text 12"));
    }

    @Test
    void noSourcesGiveNoTopSourcesLine() {
        assertFalse(ResultsSummary.markdown("example.com", List.of(checked("a.example.com", "low", 1, 0, 0, 0, null)), null, NOW)
                .contains("Top sources"));
    }

    static HostResult reviewed(String host, String severity, String review) {
        Finding f = new Finding("k", severity, "tentative", "N", "", "", "", review);
        return new HostResult(host, "example.com", HostStatus.CHECKED, 1, 0, 0, 0, List.of(f), NOW);
    }

    @Test
    void theReviewLineComesOnceFromTheMostSevereHostAndReplacesTheBuiltInSentence() {
        String md = ResultsSummary.markdown("example.com", List.of(reviewed("a.example.com", "low", "Low line."),
                reviewed("b.example.com", "high", "High line."), reviewed("c.example.com", "high", "Other high line.")), null, NOW);
        assertTrue(md.contains("Partial check: about a third of a full HIRDMAN review. High line.\n"), md);
        assertEquals(1, md.split("High line\\.", -1).length - 1, md);
        assertFalse(md.contains("Low line."));
        assertFalse(md.contains("Other high line."));
        assertFalse(md.contains("A full review shows"));
        // Hosts without a review keep the built-in sentence.
        String plain = ResultsSummary.markdown("example.com", List.of(reviewed("a.example.com", "high", null)), null, NOW);
        assertTrue(plain.contains(ResultsSummary.NOTES), plain);
    }

    @Test
    void withoutLeaksOrASiteTheSummaryIsShort() {
        List<HostResult> clean = List.of(new HostResult("dev.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), NOW));
        assertEquals("""
                ## Hirdman Radar: example.com

                1 host, 0 with leaks. Hirdman Radar summary, 2026-11-17 (UTC). Checks run 2026-11-17 (UTC).

                No leaks were counted for the checked hosts.

                Counts only: no accounts, passwords, raw records or dumps. Partial check: about a third of a full \
                HIRDMAN review. A full review shows which accounts and devices are affected and whether the passwords still \
                work.
                """, ResultsSummary.markdown("example.com", clean, null, NOW));
    }

    @Test
    void theSummaryNamesTheRangeOfTheCheckDatesAndHowManyAreOverAWeekOld() {
        HostResult recent = new HostResult("a.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), NOW);
        HostResult old = new HostResult("b.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(),
                Instant.parse("2026-11-03T08:00:00Z"));
        HostResult older = new HostResult("c.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(),
                Instant.parse("2026-10-30T08:00:00Z"));
        HostResult failed = new HostResult("d.example.com", "example.com", HostStatus.NOT_CHECKED, 0, 0, 0, 0, List.of(),
                Instant.parse("2026-01-01T00:00:00Z"));
        HostResult found = new HostResult("e.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null);
        String md = ResultsSummary.markdown("example.com", List.of(recent, old, older, failed, found), null, NOW);
        assertTrue(md.contains("Checks run 2026-10-30 to 2026-11-17 (UTC). 2 hosts were last checked more than 7 days ago.\n"), md);
        // A failed try and a host never checked are not part of the range.
        assertFalse(md.contains("2026-01-01"), md);
        String one = ResultsSummary.markdown("example.com", List.of(recent, old), null, NOW);
        assertTrue(one.contains("Checks run 2026-11-03 to 2026-11-17 (UTC). 1 host was last checked more than 7 days ago.\n"), one);
        String none = ResultsSummary.markdown("example.com", List.of(found, failed), null, NOW);
        assertFalse(none.contains("Checks run"), none);
    }

    @Test
    void aRecheckListsTheChangesSinceThePreviousCheck() {
        Instant before = NOW.minusSeconds(86_400);
        List<HostResult> rechecked = List.of(
                checked("vpn.example.com", "high", 15, 3, 40, 7, null).withPrevious(new Previous(3, 3, 41, 7, before)),
                checked("mail.example.com", "medium", 0, 0, 5, 0, null).withPrevious(Previous.FIRST),
                checked("same.example.com", "medium", 0, 0, 5, 0, null).withPrevious(new Previous(0, 0, 5, 0, before)),
                new HostResult("dev.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), NOW)
                        .withPrevious(Previous.FIRST));
        String md = ResultsSummary.markdown("example.com", rechecked, null, NOW);
        assertTrue(md.contains("""
                Since the previous check:

                - mail.example.com: new (first check)
                - vpn.example.com: Infostealer +12, Host logins -1

                Counts only:"""), md);
    }

    @Test
    void aRecheckWithoutChangesSaysSo() {
        List<HostResult> same = List.of(checked("vpn.example.com", "high", 3, 0, 0, 0, null)
                .withPrevious(new Previous(3, 0, 0, 0, NOW.minusSeconds(60))));
        assertTrue(ResultsSummary.markdown("example.com", same, null, NOW).contains("\n\nSince the previous check: no changes in the"
                + " counts.\n\nCounts only:"), ResultsSummary.markdown("example.com", same, null, NOW));
    }

    @Test
    void aFirstScanHasNoChangesSection() {
        List<HostResult> first = List.of(checked("vpn.example.com", "high", 3, 0, 0, 0, null).withPrevious(Previous.FIRST));
        assertFalse(ResultsSummary.markdown("example.com", first, null, NOW).contains("Since the previous check"));
    }
}
