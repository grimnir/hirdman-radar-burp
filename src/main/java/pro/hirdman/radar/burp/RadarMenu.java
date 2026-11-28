package pro.hirdman.radar.burp;

import static pro.hirdman.radar.ui.PlainText.menu;
import static pro.hirdman.radar.ui.PlainText.menuItem;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.ui.contextmenu.AuditIssueContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import java.awt.Component;
import java.awt.Container;
import java.net.URI;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JTabbedPane;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.jobs.JobKind;
import pro.hirdman.radar.jobs.JobQueue;
import pro.hirdman.radar.menu.MenuModel;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;
import pro.hirdman.radar.ui.SendConfirm;

/**
 * Extensions > Hirdman Radar in Burp's context menus, on requests and on issues. Items only queue jobs: no network here, no
 * focus change.
 */
public final class RadarMenu implements ContextMenuItemsProvider {

    /** Distinct hosts taken from a selection; the menu is built on the EDT, and Proxy history can select 50,000 rows. */
    static final int MAX_HOSTS = 1000;
    static final String PRIVATE = "Private project: nothing is sent";
    static final String SHOW = "Show in Hirdman Radar tab";

    private final JobQueue queue;
    private final Component tab;
    private final SendConfirm confirm;
    private final BooleanSupplier offForProject;
    private final Consumer<List<String>> reveal;
    private final Function<String, Optional<HostResult>> rows;
    private final Consumer<List<HostResult>> toOrganizer;

    /**
     * {@code dialogParent} gives Burp's main window: the user asks from Proxy or Target, not from the tab.
     * {@code offForProject} is the Private project switch; {@code rows} finds the stored row of a host, and
     * {@code toOrganizer} copies the login pages of rows to Organizer in the background.
     */
    public RadarMenu(JobQueue queue, Component tab, Supplier<Component> dialogParent, BooleanSupplier offForProject,
            Consumer<List<String>> reveal, Function<String, Optional<HostResult>> rows, Consumer<List<HostResult>> toOrganizer) {
        this(queue, tab, SendConfirm.dialog(dialogParent), offForProject, reveal, rows, toOrganizer);
    }

    RadarMenu(JobQueue queue, Component tab, SendConfirm confirm, BooleanSupplier offForProject,
            Consumer<List<String>> reveal, Function<String, Optional<HostResult>> rows, Consumer<List<HostResult>> toOrganizer) {
        this.queue = queue;
        this.tab = tab;
        this.confirm = confirm;
        this.offForProject = offForProject;
        this.reveal = reveal;
        this.rows = rows;
        this.toOrganizer = toOrganizer;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<String> hosts = hosts(event.selectedRequestResponses(), event.messageEditorRequestResponse());
        if (hosts.isEmpty()) {
            return List.of();
        }
        MenuModel model = MenuModel.of(hosts);
        JMenu root = menu("Hirdman Radar");
        if (offForProject.getAsBoolean()) {
            addPrivate(root);
        } else {
            addChecks(root, model);
        }
        root.add(item(SHOW, () -> show(hosts)));
        return List.of(root);
    }

    /** Right click on issues (Professional): the check of their hosts, their login pages and the tab. */
    @Override
    public List<Component> provideMenuItems(AuditIssueContextMenuEvent event) {
        Set<String> raw = new LinkedHashSet<>();
        for (AuditIssue issue : event.selectedIssues()) {
            if (raw.size() >= MAX_HOSTS) {
                break;
            }
            host(issue).ifPresent(raw::add);
        }
        if (raw.isEmpty()) {
            return List.of();
        }
        List<String> hosts = List.copyOf(raw);
        MenuModel model = MenuModel.of(hosts);
        List<HostResult> found = model.checkHosts().stream().map(rows).flatMap(Optional::stream).toList();
        JMenu root = menu("Hirdman Radar");
        if (offForProject.getAsBoolean()) {
            addPrivate(root);
        } else if (!model.checkHosts().isEmpty()) {
            boolean allChecked = found.size() == model.checkHosts().size() && found.stream().allMatch(RadarMenu::checked);
            root.add(allChecked ? item("Check again", () -> checkAgain(model.checkHosts())) : checkItem(model));
            root.addSeparator();
        }
        List<HostResult> logins = found.stream().filter(r -> r.login() != null).toList();
        if (!logins.isEmpty()) {
            // Local to Burp, so it works in a private project too.
            root.add(item("Send login page to Organizer", () -> toOrganizer.accept(logins)));
        }
        root.add(item(SHOW, () -> show(hosts)));
        return List.of(root);
    }

    private static boolean checked(HostResult r) {
        return r.status() == HostStatus.CHECKED || r.status() == HostStatus.CLEAN;
    }

    /** Items that would queue a job that fails at once are replaced by the reason. */
    private static void addPrivate(JMenu root) {
        JMenuItem off = menuItem(PRIVATE);
        off.setEnabled(false);
        root.add(off);
        root.addSeparator();
    }

    private void addChecks(JMenu root, MenuModel model) {
        if (!model.findDomains().isEmpty()) {
            root.add(domains("Find subdomains of", model.findDomains(),
                    d -> queue.submit(JobKind.FIND_SUBDOMAINS, d, List.of(), false)));
            root.add(domains("Find subdomains and check for leaks", model.findDomains(),
                    d -> queue.submit(JobKind.FIND_AND_CHECK, d, List.of(), false)));
            root.addSeparator();
        }
        if (model.checkLabel() != null) {
            root.add(checkItem(model));
            root.addSeparator();
        }
    }

    private JMenuItem checkItem(MenuModel model) {
        return item(String.valueOf(model.checkLabel()), () -> check(model.checkHosts()));
    }

    /** A plain check: more hosts than one server check takes are asked about first. */
    void check(List<String> hosts) {
        if (confirm.allows(queue.toSend(hosts).size())) {
            queue.submit(JobKind.CHECK_HOSTS, null, hosts, false);
        }
    }

    /** Sends every host, also those checked in the last 24 h, so all of them count for the question. */
    private void checkAgain(List<String> hosts) {
        if (confirm.allows(hosts.size())) {
            queue.checkAgain(hosts);
        }
    }

    void show(List<String> hosts) {
        show(tab, reveal, hosts);
    }

    boolean offForProject() {
        return offForProject.getAsBoolean();
    }

    void findAndCheck(String domain) {
        queue.submit(JobKind.FIND_AND_CHECK, domain, List.of(), false);
    }

    /** The distinct hosts of a selection and of the message editor, at most {@link #MAX_HOSTS}; raw, not normalized. */
    static List<String> hosts(List<HttpRequestResponse> selected, Optional<MessageEditorHttpRequestResponse> editor) {
        // Raw names are de-duplicated first, so each distinct one is normalized once.
        Set<String> raw = new LinkedHashSet<>();
        for (HttpRequestResponse rr : selected) {
            if (raw.size() >= MAX_HOSTS) {
                break;
            }
            addHost(raw, rr);
        }
        editor.ifPresent(m -> addHost(raw, m.requestResponse()));
        return List.copyOf(raw);
    }

    /** The issue's service, or the host of its base URL. */
    private static Optional<String> host(@Nullable AuditIssue issue) {
        if (issue == null) {
            return Optional.empty();
        }
        HttpService service = issue.httpService();
        if (service != null && service.host() != null && !service.host().isBlank()) {
            return Optional.of(service.host());
        }
        try {
            return Optional.ofNullable(issue.baseUrl()).map(URI::create).map(URI::getHost);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static void addHost(Collection<String> hosts, HttpRequestResponse rr) {
        Optional.ofNullable(rr).map(HttpRequestResponse::request).map(HttpRequest::httpService).map(HttpService::host)
                .ifPresent(hosts::add);
    }

    private static JMenu domains(String title, List<String> domains, Consumer<String> onClick) {
        JMenu submenu = menu(title);
        domains.forEach(d -> submenu.add(item(d, () -> onClick.accept(d))));
        return submenu;
    }

    private static JMenuItem item(String text, Runnable onClick) {
        JMenuItem item = menuItem(text);
        item.addActionListener(e -> onClick.run());
        return item;
    }

    /** "Show in Hirdman Radar tab": marks the hosts in the tab and brings the tab to the front. */
    public static void show(Component tab, Consumer<List<String>> reveal, List<String> hosts) {
        reveal.accept(hosts);
        showTab(tab);
    }

    /** Selects the tab through its nearest JTabbedPane ancestor; does nothing when there is none. */
    public static void showTab(Component tab) {
        Component child = tab;
        for (Container p = tab.getParent(); p != null; child = p, p = p.getParent()) {
            if (p instanceof JTabbedPane tabs) {
                int i = tabs.indexOfComponent(child);
                if (i >= 0) {
                    tabs.setSelectedIndex(i);
                }
                return;
            }
        }
    }
}
