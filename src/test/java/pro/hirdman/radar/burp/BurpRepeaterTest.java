package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static pro.hirdman.radar.burp.BurpOrganizerTest.FORM;
import static pro.hirdman.radar.burp.BurpOrganizerTest.OWA;
import static pro.hirdman.radar.burp.BurpOrganizerTest.request;
import static pro.hirdman.radar.burp.BurpOrganizerTest.response;
import static pro.hirdman.radar.burp.BurpOrganizerTest.row;

import burp.api.montoya.http.message.MimeType;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.HostResult;

class BurpRepeaterTest {

    /** A tab Repeater was given: the URL of the request and the tab name. */
    record Tab(String url, String name) {
    }

    final BurpOrganizerTest base = new BurpOrganizerTest();
    final List<Tab> tabs = new ArrayList<>();
    final List<String> built = new ArrayList<>();

    BurpRepeater repeater() {
        return new BurpRepeater(base.lookup(), url -> {
            built.add(url);
            return request(url);
        }, (req, name) -> tabs.add(new Tab(req.url(), name)));
    }

    @Test
    void sendsTheStoredRequestToATabNamedAfterTheHost() {
        base.inSiteMap("https://mail.example.com/owa/auth/logon.aspx", response(200, MimeType.HTML, "<form>"));
        String line = repeater().send(List.of(row("mail.example.com", OWA, 1, 0, 0)));
        assertEquals(List.of(new Tab("https://mail.example.com/owa/auth/logon.aspx", "Radar: mail.example.com")), tabs);
        assertEquals(List.of(), built);
        assertEquals("Hirdman Radar: opened 1 login page in Repeater, nothing was sent", line);
    }

    @Test
    void unloadBetweenTwoTabsOpensNoMore() {
        base.inSiteMap("https://a.example.com/owa/", response(200, MimeType.HTML, ""));
        base.inSiteMap("https://b.example.com/owa/", response(200, MimeType.HTML, ""));
        BurpRepeater r = new BurpRepeater(base.lookup(), url -> {
            built.add(url);
            return request(url);
        }, (req, name) -> {
            tabs.add(new Tab(req.url(), name));
            base.unloading = true;
        });
        r.send(List.of(row("a.example.com", OWA, 1, 0, 0), row("b.example.com", OWA, 1, 0, 0)));
        assertEquals(List.of(new Tab("https://a.example.com/owa/", "Radar: a.example.com")), tabs);
    }

    @Test
    void unloadDuringTheLookupOpensNoTab() {
        base.inSiteMap("https://a.example.com/owa/", response(200, MimeType.HTML, ""));
        base.unloadAtSiteMapItem = 0;
        repeater().send(List.of(row("a.example.com", OWA, 1, 0, 0)));
        assertEquals(List.of(), tabs);
        assertEquals(List.of(), built);
    }

    @Test
    void theProxyHistoryIsUsedWhenTheSiteMapLacksIt() {
        base.inHistory("https://mail.example.com/owa/", response(200, MimeType.HTML, ""));
        repeater().send(List.of(row("mail.example.com", OWA, 1, 0, 0)));
        assertEquals(List.of(new Tab("https://mail.example.com/owa/", "Radar: mail.example.com")), tabs);
    }

    @Test
    void withNoStoredItemTheRequestIsBuiltFromTheLoginPathAndNeverSent() {
        String line = repeater().send(List.of(row("app.example.com", FORM, 1, 0, 0)));
        assertEquals(List.of("https://app.example.com/"), built);
        assertEquals(List.of(new Tab("https://app.example.com/", "Radar: app.example.com")), tabs);
        assertEquals("Hirdman Radar: opened 1 login page in Repeater, nothing was sent. Burp had no stored request for "
                + "app.example.com/, so Repeater has a new one", line);
    }

    @Test
    void oneLookupServesManyHostsAndRowsWithoutALoginPageAreLeftOut() {
        base.inSiteMap("https://a.example.com/owa/", response(200, MimeType.HTML, ""));
        HostResult none = row("n.example.com", null, 1, 0, 0);
        repeater().send(List.of(row("a.example.com", OWA, 1, 0, 0), none, row("b.example.com", OWA, 1, 0, 0)));
        assertEquals(List.of("Radar: a.example.com", "Radar: b.example.com"), tabs.stream().map(Tab::name).toList());
        assertEquals(1, base.siteMapWalks);
        assertEquals(1, base.historyWalks);
        assertEquals(List.of("https://b.example.com/owa/"), built);
        assertEquals("Hirdman Radar: none of the selected hosts has a login page", repeater().send(List.of(none)));
    }

    @Test
    void aLongSelectionOpensOnlyTheFirstTabs() {
        List<HostResult> rows = new ArrayList<>();
        for (int i = 0; i < BurpRepeater.MAX_TABS + 4; i++) {
            rows.add(row("h" + i + ".example.com", OWA, 1, 0, 0));
        }
        String line = repeater().send(rows);
        assertEquals(BurpRepeater.MAX_TABS, tabs.size());
        assertEquals("Hirdman Radar: opened 10 login pages in Repeater, nothing was sent. 4 more were not opened, "
                + "send fewer at a time", line.substring(0, line.indexOf(". Burp had")));
    }
}
