package pro.hirdman.radar.model;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.menu.ParentDomains;

/** All host rows of the project, keyed by host. Thread-safe; listeners run on the thread that made the change. */
public final class ResultStore {

    private final Map<String, HostResult> rows = new LinkedHashMap<>();
    /** The same rows for {@link #peek}: written under the lock, read without it. */
    private final Map<String, HostResult> index = new ConcurrentHashMap<>();
    /** Hosts of each domain in store order, so a domain's rows are found without walking all of them. */
    private final Map<String, Set<String>> byDomain = new HashMap<>();
    /** Domains that have rows, for lookups on Burp's threads without the lock. */
    private final Set<String> domainIndex = ConcurrentHashMap.newKeySet();
    /** Last labels of the domains, lower-case ASCII bytes, for a no-allocation precheck on Burp's threads. */
    private volatile byte[][] lastLabels = new byte[0][];
    /** Hosts added from responses Burp saw; in memory only, and only meaningful while the row is Found. */
    private final Set<String> seen = ConcurrentHashMap.newKeySet();
    /** What the last domain scan said about each domain as a whole. */
    private final Map<String, DomainCard> cards = new HashMap<>();
    /** The totals after each finished check of each domain. */
    private final Map<String, DomainHistory> histories = new HashMap<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<HostResult>> checkListeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<List<String>>> foundListeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<HostResult>> loginListeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<Set<String>>> domainListeners = new CopyOnWriteArrayList<>();
    private final List<Consumer<Set<String>>> triageListeners = new CopyOnWriteArrayList<>();

    public void addListener(Runnable onChange) {
        listeners.add(onChange);
    }

    /** Gets the domains whose rows a change touched, on every change {@link #addListener} hears. */
    public void addDomainListener(Consumer<Set<String>> onChange) {
        domainListeners.add(onChange);
    }

    /** Gets every row a check writes. */
    public void addCheckListener(Consumer<HostResult> onChecked) {
        checkListeners.add(onChecked);
    }

    /** Gets the hosts a search adds; hosts already in the store are left out. */
    public void addFoundListener(Consumer<List<String>> onFound) {
        foundListeners.add(onFound);
    }

    /** Gets the domains of the rows a triage change touched, after the change listeners. */
    public void addTriageListener(Consumer<Set<String>> onTriage) {
        triageListeners.add(onTriage);
    }

    /** Gets a row whose login page was just noted. */
    public void addLoginListener(Consumer<HostResult> onLogin) {
        loginListeners.add(onLogin);
    }

    /** The card of the domain's last scan, if the server sent one. */
    public synchronized Optional<DomainCard> card(String domain) {
        return Optional.ofNullable(cards.get(domain));
    }

    /** Keeps the card of a domain scan; a card that says nothing leaves the old one. */
    public void card(String domain, DomainCard card) {
        Optional<String> d = HostNames.normalize(domain);
        if (d.isEmpty() || card.isEmpty()) {
            return;
        }
        synchronized (this) {
            if (card.equals(cards.put(d.get(), card))) {
                return;
            }
        }
        fire(Set.of(d.get()));
    }

    /** Every card, by domain. */
    public synchronized Map<String, DomainCard> cards() {
        return Map.copyOf(cards);
    }

    /** Puts cards loaded from the project under the ones already here, without a change event: nothing was scanned. */
    public synchronized void restoreCards(Map<String, DomainCard> loaded) {
        loaded.forEach(cards::putIfAbsent);
    }

    /** The totals after the domain's last finished checks; empty when there is none. */
    public synchronized DomainHistory history(String domain) {
        return histories.getOrDefault(domain, DomainHistory.EMPTY);
    }

    /** Adds the totals of the domain's rows as of {@code at}: a finished domain check. Equal numbers only move the date. */
    public void recordCheck(String domain, Instant at) {
        Optional<String> d = HostNames.normalize(domain);
        if (d.isEmpty()) {
            return;
        }
        List<HostResult> now = domain(d.get());
        if (now.stream().noneMatch(HostResult::checked)) {
            return;
        }
        DomainHistory.Entry entry = DomainHistory.entryOf(now, at);
        synchronized (this) {
            histories.merge(d.get(), DomainHistory.EMPTY.with(entry), (old, one) -> old.with(entry));
        }
        fire(Set.of(d.get()));
    }

    /** Every history, by domain. */
    public synchronized Map<String, DomainHistory> histories() {
        return Map.copyOf(histories);
    }

    /** Puts histories loaded from the project before the checks made here meanwhile, without a change event. */
    public synchronized void restoreHistories(Map<String, DomainHistory> loaded) {
        loaded.forEach((d, h) -> histories.merge(d, h, (mine, saved) -> saved.then(mine)));
    }

    /** Notes a login page on a host that has a row, when it says more than the one already noted. */
    public boolean noteLogin(String host, LoginPage page) {
        Optional<String> h = HostNames.normalize(host);
        if (h.isEmpty()) {
            return false;
        }
        HostResult row;
        synchronized (this) {
            HostResult old = rows.get(h.get());
            if (old == null || !page.betterThan(old.login())) {
                return false;
            }
            row = old.withLogin(page);
            store(row);
        }
        fire(Set.of(row.domain()));
        loginListeners.forEach(l -> l.accept(row));
        return true;
    }

    /** Adds discovered hosts as Found; rows that already exist are left as they are. */
    public void found(String domain, Collection<String> hosts) {
        found(domain, hosts, Map.of());
    }

    /**
     * Adds discovered hosts as Found with the server's priority for each ({@code priorities} by normalized host, 0 to 3). A
     * row that exists keeps everything but its priority, which the server's newer word replaces.
     */
    public void found(String domain, Collection<String> hosts, Map<String, Integer> priorities) {
        Optional<String> d = HostNames.normalize(domain);
        if (d.isEmpty()) {
            return;
        }
        List<String> added = new ArrayList<>();
        boolean changed = false;
        synchronized (this) {
            for (String raw : hosts) {
                Optional<String> h = HostNames.normalize(raw);
                if (h.isEmpty()) {
                    continue;
                }
                Integer priority = priorities.get(h.get());
                HostResult old = rows.get(h.get());
                if (old == null) {
                    store(HostResult.withoutCounts(h.get(), d.get(), HostStatus.FOUND, null).withPriority(priority));
                    added.add(h.get());
                } else if (priority != null && !priority.equals(old.priority()) && old.domain().equals(d.get())) {
                    store(old.withPriority(priority));
                    changed = true;
                }
            }
        }
        if (!added.isEmpty() || changed) {
            fire(Set.of(d.get()));
        }
        if (!added.isEmpty()) {
            List<String> found = List.copyOf(added);
            foundListeners.forEach(l -> l.accept(found));
        }
    }

    /**
     * Adds hosts seen in Burp's responses as Found rows of {@code domain}, marked "seen in responses"; a host that already
     * has a row is left alone. Returns the hosts added, normalized. Nothing is sent anywhere.
     */
    public List<String> foundSeen(String domain, Collection<String> hosts) {
        Optional<String> d = HostNames.normalize(domain);
        if (d.isEmpty()) {
            return List.of();
        }
        List<String> added = new ArrayList<>();
        synchronized (this) {
            for (String raw : hosts) {
                Optional<String> h = HostNames.normalize(raw);
                if (h.isPresent() && !rows.containsKey(h.get())) {
                    store(HostResult.withoutCounts(h.get(), d.get(), HostStatus.FOUND, null));
                    seen.add(h.get());
                    added.add(h.get());
                }
            }
        }
        if (!added.isEmpty()) {
            fire(Set.of(d.get()));
            List<String> found = List.copyOf(added);
            foundListeners.forEach(l -> l.accept(found));
        }
        return added;
    }

    /** Whether the domain has any row; no lock, for Burp's threads. The name must be normalized. */
    public boolean hasDomain(String domain) {
        return domainIndex.contains(domain);
    }

    /** Whether the table has any domain at all; no lock. */
    public boolean hasDomains() {
        return !domainIndex.isEmpty();
    }

    /** Whether the row was added from responses and is still not checked. */
    public boolean seenInResponses(String host) {
        HostResult r = seen.contains(host) ? index.get(host) : null;
        return r != null && r.status() == HostStatus.FOUND;
    }

    /** A host the server skipped at the hourly limit: a new one is added as Found, an existing row is left as it is. */
    public Optional<HostResult> skipped(@Nullable String domain, String host) {
        Optional<String> h = HostNames.normalize(host);
        if (h.isEmpty()) {
            return Optional.empty();
        }
        HostResult row;
        boolean added;
        synchronized (this) {
            HostResult old = rows.get(h.get());
            added = old == null;
            row = old != null ? old
                    : HostResult.withoutCounts(h.get(), HostNames.normalize(domain).orElse(ParentDomains.base(h.get())),
                            HostStatus.FOUND, null);
            if (added) {
                store(row);
            }
        }
        if (added) {
            fire(Set.of(row.domain()));
            foundListeners.forEach(l -> l.accept(List.of(row.host())));
        }
        return Optional.of(row);
    }

    /** Records a check. A host already in the store keeps its domain and login page; an invalid host is ignored. */
    public Optional<HostResult> apply(@Nullable String domain, Check e, Instant now) {
        Optional<String> h = HostNames.normalize(e.domain());
        if (h.isEmpty()) {
            return Optional.empty();
        }
        HostResult row;
        synchronized (this) {
            HostResult old = rows.get(h.get());
            String d = old != null ? old.domain() : HostNames.normalize(domain).orElse(ParentDomains.base(h.get()));
            HostResult fresh = row(h.get(), d, e, now).withPrevious(previous(old, e.checkedAt(now)));
            // The server's priority comes with the subdomain list, not with a check: the row keeps what it had.
            if (old != null && old.priority() != null) {
                fresh = fresh.withPriority(old.priority());
            }
            HostResult made = old == null || old.login() == null ? fresh : fresh.withLogin(old.login());
            // The reviewer's status and note outlive a check.
            row = old == null ? made : made.withTriage(old.triage());
            store(row);
        }
        fire(Set.of(row.domain()));
        checkListeners.forEach(l -> l.accept(row));
        return Optional.of(row);
    }

    /**
     * The counts a check is compared with: the old row's when it was counted, else what that row compared with. A replay of
     * the check already shown keeps its comparison; a host never checked before is a first check.
     */
    private static HostResult.@Nullable Previous previous(@Nullable HostResult old, Instant checkedAt) {
        if (old == null || old.status() == HostStatus.FOUND) {
            return HostResult.Previous.FIRST;
        }
        if (old.checked() && !checkedAt.equals(old.checkedAt())) {
            return HostResult.Previous.of(old);
        }
        return old.previous();
    }

    private static HostResult row(String host, String domain, Check e, Instant now) {
        Instant at = e.checkedAt(now);
        if (!e.checked()) {
            return HostResult.withoutCounts(host, domain, HostStatus.NOT_CHECKED, at);
        }
        HostStatus status = e.findings().isEmpty() ? HostStatus.CLEAN : HostStatus.CHECKED;
        return new HostResult(host, domain, status, Math.max(0, e.stealerCount()), Math.max(0, e.hcCorpFound()),
                Math.max(0, e.hcOriginFound()), sum(e.dbEmailCount(), e.dbUrlCount()), e.findings(), at, e.breachSources(), null,
                e.wasReplayed(), null, e.root());
    }

    /** Server counts are never negative here, and a sum too big for a long stops at the top. */
    private static long sum(long a, long b) {
        long s = Math.max(0, a) + Math.max(0, b);
        return s < 0 ? Long.MAX_VALUE : s;
    }

    /**
     * An import: {@code added} hosts the project did not have, {@code updated} rows replaced by a newer check, {@code kept}
     * rows whose check in the project is as new or newer, {@code full} hosts left out at the project's row limit.
     */
    public record Merged(int added, int updated, int kept, int full) {
    }

    /**
     * Adds imported rows, already checked by the caller: per host the newer check wins, a tie keeps the project's row, and
     * the project's login page stays when it says more. Change listeners hear once; check listeners do not, as nothing was
     * checked.
     */
    public Merged merge(Collection<HostResult> imported) {
        return merge(imported, ResultsJson.MAX_ROWS);
    }

    Merged merge(Collection<HostResult> imported, int maxRows) {
        int added = 0;
        int updated = 0;
        int kept = 0;
        int full = 0;
        Set<String> domains = new LinkedHashSet<>();
        synchronized (this) {
            for (HostResult row : imported) {
                HostResult old = rows.get(row.host());
                if (old == null) {
                    if (rows.size() >= maxRows) {
                        full++;
                        continue;
                    }
                    added++;
                } else {
                    if (!newer(row, old)) {
                        kept++;
                        continue;
                    }
                    if (old.login() != null && old.login().betterThan(row.login())) {
                        row = row.withLogin(old.login());
                    }
                    row = row.withTriage(old.triage());
                    updated++;
                    domains.add(old.domain());
                }
                store(row);
                domains.add(row.domain());
            }
        }
        if (!domains.isEmpty()) {
            fire(Set.copyOf(domains));
        }
        return new Merged(added, updated, kept, full);
    }

    /**
     * Puts rows loaded from the project under the rows already here: a host the store has keeps its row, which came later.
     * Change listeners hear once; domain listeners hear only the domains whose saved rows lost a host to another domain, as
     * their saved block no longer matches; check and found listeners do not hear, as nothing was checked.
     */
    public void restore(Collection<HostResult> loaded) {
        restore(loaded, ResultsJson.MAX_ROWS);
    }

    void restore(Collection<HostResult> loaded, int maxRows) {
        boolean changed = false;
        Set<String> stale = new LinkedHashSet<>();
        synchronized (this) {
            for (HostResult row : loaded) {
                HostResult here = rows.get(row.host());
                if (here != null) {
                    if (!here.domain().equals(row.domain())) {
                        stale.add(row.domain());
                    } else if (here.triage().isDefault() && !row.triage().isDefault()) {
                        // A check landed during the load: the saved triage still belongs to the host.
                        store(here.withTriage(row.triage()));
                        stale.add(row.domain());
                        changed = true;
                    }
                } else if (rows.size() < maxRows) {
                    store(row);
                    changed = true;
                }
            }
        }
        if (changed || !stale.isEmpty()) {
            fire(Set.copyOf(stale));
        }
    }

    private static boolean newer(HostResult row, HostResult old) {
        return row.checkedAt() != null && (old.checkedAt() == null || row.checkedAt().isAfter(old.checkedAt()));
    }

    /**
     * Changes the triage of the hosts that have a row, each from its own: {@code change} gets the row's triage and returns the
     * new one. Returns how many rows changed; change listeners hear once, and only when some did.
     */
    public int triage(Collection<String> hosts, UnaryOperator<Triage> change) {
        int changed = 0;
        Set<String> domains = new LinkedHashSet<>();
        synchronized (this) {
            for (String raw : hosts) {
                HostResult row = HostNames.normalize(raw).map(rows::get).orElse(null);
                if (row != null) {
                    Triage now = change.apply(row.triage());
                    if (!now.equals(row.triage())) {
                        store(row.withTriage(now));
                        domains.add(row.domain());
                        changed++;
                    }
                }
            }
        }
        if (changed > 0) {
            Set<String> touched = Set.copyOf(domains);
            fire(touched);
            triageListeners.forEach(l -> l.accept(touched));
        }
        return changed;
    }

    public void remove(Collection<String> hosts) {
        Set<String> domains = new LinkedHashSet<>();
        synchronized (this) {
            for (String raw : hosts) {
                HostNames.normalize(raw).map(this::drop).ifPresent(gone -> domains.add(gone.domain()));
            }
        }
        if (!domains.isEmpty()) {
            fire(Set.copyOf(domains));
        }
    }

    /** Called on Burp's traffic threads: the name is normalized before the lock is taken. */
    public Optional<HostResult> host(String host) {
        Optional<String> h = HostNames.normalize(host);
        if (h.isEmpty()) {
            return Optional.empty();
        }
        synchronized (this) {
            return Optional.ofNullable(rows.get(h.get()));
        }
    }

    /**
     * For Burp's traffic threads: no lock and no regex. The name is only lower-cased and stripped of a trailing dot, so
     * anything odd simply finds no row.
     */
    public Optional<HostResult> peek(@Nullable String host) {
        if (host == null) {
            return Optional.empty();
        }
        HostResult r = index.get(host);
        if (r == null) {
            String h = host.toLowerCase(Locale.ROOT);
            r = index.get(h.endsWith(".") ? h.substring(0, h.length() - 1) : h);
        }
        return Optional.ofNullable(r);
    }

    /** When the host was last checked successfully; empty for found hosts and failed checks. */
    public Optional<Instant> lastChecked(String host) {
        return host(host).filter(HostResult::checked).map(HostResult::checkedAt);
    }

    public synchronized List<HostResult> domain(String domain) {
        Set<String> hosts = byDomain.get(domain);
        return hosts == null ? List.of() : hosts.stream().map(rows::get).toList();
    }

    /** Domains in the order their first host arrived. */
    public synchronized List<String> domains() {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        rows.values().forEach(r -> out.add(r.domain()));
        return List.copyOf(out);
    }

    public synchronized List<HostResult> all() {
        return List.copyOf(rows.values());
    }

    synchronized int size() {
        return rows.size();
    }

    /** Puts a fully formed row, as loaded from the project; the caller has validated it. */
    synchronized void put(HostResult row) {
        store(row);
    }

    /** Puts a row under the lock; a row that moves to another domain goes to the end, in both maps alike. */
    private void store(HostResult row) {
        HostResult old = rows.get(row.host());
        if (old != null && !old.domain().equals(row.domain())) {
            drop(row.host());
        }
        rows.put(row.host(), row);
        index.put(row.host(), row);
        byDomain.computeIfAbsent(row.domain(), d -> new LinkedHashSet<>()).add(row.host());
        if (domainIndex.add(row.domain())) {
            refreshLastLabels();
        }
    }

    /** Under the lock, when the set of domains changed. */
    private void refreshLastLabels() {
        Set<String> labels = new LinkedHashSet<>();
        for (String d : domainIndex) {
            labels.add(d.substring(d.lastIndexOf('.') + 1));
        }
        lastLabels = labels.stream().map(l -> l.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)).toArray(byte[][]::new);
    }

    /** The distinct last labels of all domains, as bytes; a name under a domain must end in one of them. Do not modify. */
    public byte[][] lastLabels() {
        return lastLabels;
    }

    /** Takes a host out of both maps under the lock; returns its row, or null when it was not there. */
    private @Nullable HostResult drop(String host) {
        HostResult gone = rows.remove(host);
        if (gone == null) {
            return null;
        }
        index.remove(host);
        seen.remove(host);
        Set<String> hosts = byDomain.get(gone.domain());
        if (hosts != null && hosts.remove(host) && hosts.isEmpty()) {
            byDomain.remove(gone.domain());
            domainIndex.remove(gone.domain());
            refreshLastLabels();
            cards.remove(gone.domain());
            histories.remove(gone.domain());
        }
        return gone;
    }

    private void fire(Set<String> domains) {
        listeners.forEach(Runnable::run);
        domainListeners.forEach(l -> l.accept(domains));
    }
}
