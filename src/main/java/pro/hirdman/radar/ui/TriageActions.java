package pro.hirdman.radar.ui;

import java.awt.Component;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;
import javax.swing.AbstractAction;
import javax.swing.JComponent;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.KeyStroke;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Triage;

/**
 * Sets the triage of the selected rows: F2 on the Triage cell and the row menu open the dialog, the status menu sets one status
 * on every selected row. A note is edited for one row only; several rows get a status and keep their own notes.
 */
final class TriageActions {

    /** The F2 action's name in the table's action map. */
    static final String F2 = "radar.triage";

    /** Opens the dialog for {@code hosts} hosts, starting from {@code current}; empty when cancelled. Tests replace it. */
    @FunctionalInterface
    interface Ask {
        Optional<Triage> ask(Triage current, int hosts);
    }

    final JMenuItem editItem = new JMenuItem("Triage and note...");
    final JMenu statusMenu = new JMenu("Set triage status");
    Ask ask;

    private final ResultsTable table;
    private final ResultStore store;

    /** {@code parent} gives the window the dialog opens over, {@code theme} styles it. */
    TriageActions(ResultsTable table, ResultStore store, Supplier<@Nullable Component> parent, Consumer<Component> theme) {
        this.table = table;
        this.store = store;
        this.ask = (current, hosts) -> TriageDialog.show(parent.get(), theme, current, hosts);
        editItem.addActionListener(e -> edit());
        for (Triage.Status s : Triage.Status.values()) {
            JMenuItem item = new JMenuItem(s.label());
            item.addActionListener(e -> setStatus(s));
            statusMenu.add(item);
        }
        KeyStroke f2 = KeyStroke.getKeyStroke(KeyEvent.VK_F2, 0);
        table.getInputMap(JComponent.WHEN_FOCUSED).put(f2, F2);
        table.getActionMap().put(F2, new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                if (onTriageCell()) {
                    edit();
                }
            }
        });
    }

    /** Whether the cell the user is on is a Triage cell. */
    private boolean onTriageCell() {
        int lead = table.getColumnModel().getSelectionModel().getLeadSelectionIndex();
        return lead >= 0 && lead < table.getColumnCount()
                && table.convertColumnIndexToModel(lead) == ResultsTableModel.TRIAGE;
    }

    /** Enables the items for the selection and words the first one for it. */
    void prepare() {
        int n = table.getSelectedRowCount();
        editItem.setEnabled(n > 0);
        statusMenu.setEnabled(n > 0);
        editItem.setText(n > 1 ? "Triage status of " + n + " hosts..." : "Triage and note...");
    }

    /** The dialog for the selected rows. */
    void edit() {
        List<String> hosts = table.selectedHosts();
        if (hosts.isEmpty()) {
            return;
        }
        // From the store: the table may not have shown the last change yet.
        Triage current = store.host(hosts.get(0)).map(HostResult::triage).orElse(Triage.NONE);
        ask.ask(current, hosts.size()).ifPresent(t -> {
            if (hosts.size() == 1) {
                store.triage(hosts, old -> t);
            } else {
                store.triage(hosts, old -> new Triage(t.status(), old.note()));
            }
        });
    }

    /** One status for every selected row, each keeping its note. */
    void setStatus(Triage.Status status) {
        store.triage(table.selectedHosts(), old -> new Triage(status, old.note()));
    }
}
