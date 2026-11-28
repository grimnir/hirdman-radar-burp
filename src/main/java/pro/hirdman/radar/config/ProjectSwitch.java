package pro.hirdman.radar.config;

import burp.api.montoya.persistence.PersistedObject;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/** The "Private project" switch, kept in the project file; read on every request, so cached. */
public final class ProjectSwitch {

    static final String KEY = "hirdman.radar.off";

    private final PersistedObject data;
    private volatile boolean off;
    private final List<Consumer<Boolean>> listeners = new CopyOnWriteArrayList<>();

    public ProjectSwitch(PersistedObject data) {
        this.data = data;
        this.off = Boolean.TRUE.equals(data.getBoolean(KEY));
    }

    public boolean off() {
        return off;
    }

    public void set(boolean value) {
        boolean changed = off != value;
        off = value;
        data.setBoolean(KEY, value);
        if (changed) {
            listeners.forEach(l -> l.accept(value));
        }
    }

    /** Hears each change, on the thread that made it: the tab's box and the menu bar's item, both on the EDT. */
    public void addListener(Consumer<Boolean> onChange) {
        listeners.add(onChange);
    }
}
