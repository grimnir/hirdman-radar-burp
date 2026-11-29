package pro.hirdman.radar.export;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.model.LoginPage;

class TargetListsTest {

    static final Instant AT = Instant.parse("2026-11-18T09:30:00Z");

    final HostResult vpn = new HostResult("vpn.example.com", "example.com", HostStatus.CHECKED, 1, 0, 0, 0, List.of(), AT, List.of(),
            new LoginPage(LoginPage.Kind.KNOWN_PATH, "FortiGate SSL VPN", "/remote/login"));
    final HostResult www = new HostResult("www.example.com", "example.com", HostStatus.CLEAN, 0, 0, 0, 0, List.of(), AT);
    final HostResult found = new HostResult("new.example.com", "example.com", HostStatus.FOUND, 0, 0, 0, 0, List.of(), null);
    final List<HostResult> rows = List.of(vpn, www, found);

    @Test
    void hostsAreOnePerLineInTheOrderShown() {
        assertEquals("vpn.example.com\nwww.example.com\nnew.example.com\n", TargetLists.hosts(rows));
    }

    @Test
    void urlsAreHttpsRoots() {
        assertEquals("https://vpn.example.com/\nhttps://www.example.com/\nhttps://new.example.com/\n", TargetLists.urls(rows));
    }

    @Test
    void loginPagesAreTheHostWithThePathOfTheLoginPageSeen() {
        assertEquals("https://vpn.example.com/remote/login\n", TargetLists.loginPages(rows));
        HostResult odd = vpn.withLogin(new LoginPage(LoginPage.Kind.PASSWORD_FORM, "Password form", "login"));
        assertEquals("https://vpn.example.com/login\n", TargetLists.loginPages(List.of(odd)));
    }

    @Test
    void noRowsGiveEmptyFiles() {
        assertEquals("", TargetLists.hosts(List.of()));
        assertEquals("", TargetLists.urls(List.of()));
        assertEquals("", TargetLists.loginPages(List.of(www)));
    }
}
