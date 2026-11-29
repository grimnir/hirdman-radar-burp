package pro.hirdman.radar.ui;

import java.awt.Component;
import java.awt.FontMetrics;
import java.awt.Insets;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.util.function.Supplier;
import javax.swing.JComponent;
import javax.swing.JTable;
import javax.swing.JViewport;
import javax.swing.event.ChangeEvent;
import javax.swing.event.TableColumnModelEvent;
import javax.swing.event.TableColumnModelListener;
import javax.swing.event.ListSelectionEvent;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableColumn;

/**
 * Keeps one column as wide as its longest name, measured with the font and insets of the renderer that draws it, up to about
 * half of the visible table. A drag on the column is kept until {@link #reset()}.
 */
final class NameColumn {

    /** Room for the sort arrow and the sub-pixel rounding of the font. */
    static final int MARGIN = 24;

    private final JTable table;
    private final int modelColumn;
    private final Supplier<Iterable<String>> names;
    private boolean dragged;

    NameColumn(JTable table, int modelColumn, Supplier<Iterable<String>> names) {
        this.table = table;
        this.modelColumn = modelColumn;
        this.names = names;
        table.getColumnModel().addColumnModelListener(new TableColumnModelListener() {
            @Override
            public void columnMarginChanged(ChangeEvent e) {
                keepDrag();
            }

            @Override
            public void columnAdded(TableColumnModelEvent e) {
            }

            @Override
            public void columnRemoved(TableColumnModelEvent e) {
            }

            @Override
            public void columnMoved(TableColumnModelEvent e) {
            }

            @Override
            public void columnSelectionChanged(ListSelectionEvent e) {
            }
        });
        // The table tracks its viewport's width, so a viewport resize reaches this listener too; the cap follows it.
        table.addComponentListener(new ComponentAdapter() {
            @Override
            public void componentResized(ComponentEvent e) {
                refit();
            }
        });
    }

    /** Forget a manual width: the next fit applies. */
    void reset() {
        dragged = false;
    }

    boolean dragged() {
        return dragged;
    }

    private @org.jspecify.annotations.Nullable TableColumn column() {
        int view = table.convertColumnIndexToView(modelColumn);
        return view < 0 ? null : table.getColumnModel().getColumn(view);
    }

    private void keepDrag() {
        JTableHeader header = table.getTableHeader();
        TableColumn col = column();
        if (col != null && header != null && col.equals(header.getResizingColumn())) {
            dragged = true;
            col.setPreferredWidth(col.getWidth());
        }
    }

    /** Fits the column to the names unless the user dragged it. */
    void refit() {
        TableColumn col = column();
        if (col == null || dragged) {
            return;
        }
        int view = table.convertColumnIndexToView(modelColumn);
        Component cell = table.getCellRenderer(0, view).getTableCellRendererComponent(table, "", false, false, 0, view);
        FontMetrics cells = cell.getFontMetrics(cell.getFont());
        Insets in = cell instanceof JComponent j ? j.getInsets() : new Insets(0, 0, 0, 0);
        JTableHeader header = table.getTableHeader();
        int head = header == null || header.getFont() == null ? 0
                : header.getFontMetrics(header.getFont()).stringWidth(String.valueOf(col.getHeaderValue()));
        int width = head;
        for (String name : names.get()) {
            width = Math.max(width, cells.stringWidth(name));
        }
        int extra = in.left + in.right + table.getIntercellSpacing().width + MARGIN;
        width += extra;
        int visible = table.getParent() instanceof JViewport v ? v.getWidth() : table.getWidth();
        if (visible > 0) {
            width = Math.min(width, Math.max(visible / 2, head + extra));
        }
        // The fit is also the floor, so a crowded table squeezes the other columns first.
        col.setMaxWidth(Integer.MAX_VALUE);
        col.setMinWidth(width);
        col.setPreferredWidth(width);
    }
}
