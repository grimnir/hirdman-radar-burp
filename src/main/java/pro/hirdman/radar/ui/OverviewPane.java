package pro.hirdman.radar.ui;

import java.awt.Component;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.function.Consumer;
import javax.swing.AbstractAction;
import javax.swing.JComponent;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import pro.hirdman.radar.jobs.StatusText;
import pro.hirdman.radar.model.ResultStore;

/** The table of all domains shown in place of the host table; a double click or Enter opens a domain. */
final class OverviewPane {

    final DomainsOverviewModel model;
    final JTable table;
    private final JScrollPane scroll;
    private final Consumer<String> open;

    /** {@code open} gets the domain the user chose. */
    OverviewPane(ResultStore store, Consumer<String> open) {
        this.model = new DomainsOverviewModel(store);
        this.open = open;
        this.table = new JTable(model);
        table.setRowSorter(new TableRowSorter<>(model));
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);
        // The domain risk is the server's word: a value that looks like markup is text, never HTML.
        DefaultTableCellRenderer text = new DefaultTableCellRenderer();
        text.putClientProperty("html.disable", Boolean.TRUE);
        table.setDefaultRenderer(String.class, text);
        DefaultTableCellRenderer numbers = new DefaultTableCellRenderer();
        numbers.setHorizontalAlignment(DefaultTableCellRenderer.RIGHT);
        table.setDefaultRenderer(Integer.class, numbers);
        table.setDefaultRenderer(Long.class, numbers);
        table.setToolTipText("Double-click a domain, or press Enter, to open it.");
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                int row = table.rowAtPoint(e.getPoint());
                if (e.getClickCount() == 2 && !SwingUtilities.isRightMouseButton(e) && row >= 0) {
                    openRow(row);
                }
            }
        });
        KeyStroke enter = KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0);
        table.getInputMap(JComponent.WHEN_FOCUSED).put(enter, "radar.open");
        table.getActionMap().put("radar.open", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                int row = table.getSelectedRow();
                if (row >= 0) {
                    openRow(row);
                }
            }
        });
        this.scroll = new JScrollPane(table);
    }

    Component component() {
        return scroll;
    }

    void refresh() {
        model.refresh();
    }

    /** Opens the domain of a row of the model. */
    void open(int modelRow) {
        open.accept(model.domainAt(modelRow));
    }

    private void openRow(int viewRow) {
        open(table.convertRowIndexToModel(viewRow));
    }

    /** "3 domains, 41 hosts, 9 with leaks" for the line above the table. */
    String summary() {
        long hosts = 0;
        long leaks = 0;
        for (int i = 0; i < model.getRowCount(); i++) {
            hosts += (Integer) model.getValueAt(i, DomainsOverviewModel.HOSTS);
            leaks += (Integer) model.getValueAt(i, DomainsOverviewModel.LEAKS);
        }
        return StatusText.count(model.getRowCount(), "domain") + ", " + StatusText.count(hosts, "host") + ", " + leaks
                + " with leaks";
    }
}
