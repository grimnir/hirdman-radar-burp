package pro.hirdman.radar.ui;

import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.KeyboardFocusManager;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseEvent;
import java.text.NumberFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import javax.swing.JTable;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableColumn;
import javax.swing.table.TableRowSorter;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.Risk;
import pro.hirdman.radar.model.Triage;

/** The results table: sortable columns, risk colours, selection kept by host across refreshes. */
public final class ResultsTable extends JTable {

    /** Blank (unknown) counts sort below zero. */
    private static final Comparator<Object> COUNTS = Comparator.comparingLong(v -> v instanceof Number n ? n.longValue() : -1);
    /** Type sorts by importance, not by letters; an empty cell is the least. */
    private static final List<String> TYPES = List.of("", "Other", "API/dev", "Business systems", "Remote access");
    private static final Comparator<Object> IMPORTANCE = Comparator.comparingInt(v -> TYPES.indexOf(String.valueOf(v)));
    private static final Comparator<Object> TEXT = (a, b) -> ((String) a).compareTo((String) b);
    private static final List<Integer> STRING_COLUMNS = List.of(ResultsTableModel.HOST, ResultsTableModel.START, ResultsTableModel.SCOPE,
            ResultsTableModel.CHANGE, ResultsTableModel.LATEST, ResultsTableModel.LOGIN, ResultsTableModel.STATUS,
            ResultsTableModel.TRAFFIC);
    /** The triage statuses in the order of the work, for sorting the Triage column. */
    private static final List<String> TRIAGE_ORDER = Arrays.stream(Triage.Status.values()).map(Triage.Status::label).toList();
    /** Model columns that hold counts. */
    private static final Set<Integer> COUNT_COLUMNS = Set.of(ResultsTableModel.STEALER, ResultsTableModel.WORK,
            ResultsTableModel.PERSONAL, ResultsTableModel.DB, ResultsTableModel.BURP);

    /** Header tips by model column; Host needs none. */
    private static final List<String> HEADER_TIPS = Arrays.asList(null,
            "Where to start, P1 first: a score from the login page seen in Burp (VPN, sign-on or remote access 3, other known"
                    + " product or HTTP auth 2, password form 1), Infostealer 3, Work 2 and Host logins 1, a breach in the last 12"
                    + " months 1 and the server's top importance 2. Worked out here, not saved or sent. Hover a cell for the"
                    + " reasons. The table starts in this order, hosts in scope first.",
            "Highest severity among the host's findings.",
            "In or out of Burp's target scope.",
            "How important the server finds the subdomain. Remote access: mail, owa, vpn, sso, auth, login, adfs, citrix,"
                    + " rdp. Business systems: admin, git, jira, confluence, wiki, crm, erp, portal, jenkins, grafana, intranet."
                    + " API/dev: api, dev, test, stage, uat, beta, demo. Other: the rest. The server reads every part of the"
                    + " name and takes the highest, so wiki-dev is Business systems. Empty when the server did not say.",
            "Infostealer log records that mention the host.",
            "Breach records with work email addresses.",
            "Breach records with credentials for a site on this host, whoever they belong to. For a public service these are"
                    + " its users.",
            "Records in breached databases that mention the host, with an email or a URL.",
            "Counts up or down since the host's previous check; new: a first check that found leaks. Hover a cell for the"
                    + " previous counts.",
            "Newest known breach date among the 10 largest breach sources. Infostealer logs, database records and some"
                    + " sources have no date, so newer leaks may exist. Hover a cell for the sources.",
            "A login page seen in Burp traffic for this host.",
            "Issues of Medium severity or higher that Burp holds for the host, not counting this plugin's own. Read from Burp"
                    + " when the domain is shown, then kept up to date from the scanner. Not saved.",
            "Whether Burp has traffic for the host: yes after a request passed Burp or the site map holds a response, no when"
                    + " it holds none, blank until Burp was asked. Worked out here, not saved.",
            "Your own status for the host, as in Burp's Organizer: New, In progress, Done, Ignored or Reported. Press F2 on the"
                    + " cell or use the right-click menu to change it and to add a note; hover a cell to read the note. Saved"
                    + " in the project and in the JSON export, never sent to the server.",
            "Hover a cell for the time of the last check.");
    /** The widest usual value of each model column; Host is measured on its rows. */
    private static final List<String> SAMPLES = List.of("", "P1", "Medium", "out", "Business systems", "000,000", "000,000",
            "000,000", "0,000,000", "Infostealer +000", "2024-03-21", "FortiGate SSL VPN", "000", "no", "In progress", "Checked (nothing found)");

    /** Room for the sort arrow and the cell insets. */
    private static final int MARGIN = 24;

    private final ResultsTableModel model;
    private final Renderer renderer;
    /** Status's own fitted width, the least it gets when the rest is shared out. */
    private int statusWidth;
    /** The host set Host's width was fitted to. */
    private long fittedHosts = -1;
    /** The domain Host's width was fitted for; a drag lasts until it changes. */
    private @Nullable String fittedDomain;
    private final NameColumn hostFit;

    public ResultsTable(ResultsTableModel model) {
        super(model);
        this.model = model;
        this.renderer = new Renderer(model);
        this.hostFit = new NameColumn(this, ResultsTableModel.HOST, () -> {
            List<String> hosts = new ArrayList<>(model.getRowCount());
            for (int i = 0; i < model.getRowCount(); i++) {
                hosts.add(model.rowAt(i).host());
            }
            return hosts;
        });
        TableRowSorter<ResultsTableModel> sorter = new TableRowSorter<>(model);
        for (int c : COUNT_COLUMNS) {
            sorter.setComparator(c, COUNTS);
        }
        sorter.setComparator(ResultsTableModel.TYPE, IMPORTANCE);
        sorter.setComparator(ResultsTableModel.TRIAGE, Comparator.comparingInt(v -> TRIAGE_ORDER.indexOf(String.valueOf(v))));
        // Host names are lower-case ASCII and dates ISO, so code point order is the order; the Collator is far slower.
        for (int c : STRING_COLUMNS) {
            sorter.setComparator(c, TEXT);
        }
        setRowSorter(sorter);
        setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        setFillsViewportHeight(true);
        setAutoResizeMode(AUTO_RESIZE_LAST_COLUMN);
        // Tab moves on to the next control instead of the next cell.
        setFocusTraversalKeys(KeyboardFocusManager.FORWARD_TRAVERSAL_KEYS, Set.of(KeyStroke.getKeyStroke(KeyEvent.VK_TAB, 0),
                KeyStroke.getKeyStroke(KeyEvent.VK_TAB, InputEvent.CTRL_DOWN_MASK)));
        setFocusTraversalKeys(KeyboardFocusManager.BACKWARD_TRAVERSAL_KEYS, Set.of(
                KeyStroke.getKeyStroke(KeyEvent.VK_TAB, InputEvent.SHIFT_DOWN_MASK),
                KeyStroke.getKeyStroke(KeyEvent.VK_TAB, InputEvent.SHIFT_DOWN_MASK | InputEvent.CTRL_DOWN_MASK)));
        // JTable answers tooltips only once registered.
        setToolTipText("");
        getTableHeader().addPropertyChangeListener("font", e -> fitColumns());
        model.addTableModelListener(e -> {
            String domain = model.domain();
            if (!Objects.equals(domain, fittedDomain)) {
                fittedDomain = domain;
                hostFit.reset();
                fitHost();
            } else if (model.hostsVersion() != fittedHosts) {
                fitHost();
            }
        });
        fitColumns();
    }

    /** Burp's theme sets the font after construction; the widths follow it. */
    @Override
    public void setFont(Font font) {
        super.setFont(font);
        if (model != null) {
            fitColumns();
        }
    }

    /** Each column as wide as its usual value or its name, Host as its longest name; Status alone grows without a cap. */
    private void fitColumns() {
        FontMetrics cells = getFontMetrics(getFont());
        FontMetrics names = headerMetrics(cells);
        for (int c = 0; c < getColumnCount(); c++) {
            TableColumn col = getColumnModel().getColumn(c);
            int m = col.getModelIndex();
            if (m == ResultsTableModel.HOST) {
                continue;
            }
            int width = Math.max(cells.stringWidth(SAMPLES.get(m)), names.stringWidth(model.getColumnName(m))) + MARGIN;
            col.setPreferredWidth(width);
            if (m == ResultsTableModel.STATUS) {
                col.setMaxWidth(Integer.MAX_VALUE);
                statusWidth = width;
            } else {
                col.setMaxWidth(width * 3);
            }
        }
        fitHost();
    }

    /** Themes often draw the header bold or larger than the cells. */
    private FontMetrics headerMetrics(FontMetrics cells) {
        JTableHeader header = getTableHeader();
        return header == null || header.getFont() == null ? cells : header.getFontMetrics(header.getFont());
    }

    /** Host is as wide as its longest name, so the counts sit next to the names; a drag widens it until the domain changes. */
    private void fitHost() {
        fittedHosts = model.hostsVersion();
        hostFit.refit();
    }

    /** Columns made again, by a structure change or by the model, start at 75 px: they are fitted again. */
    @Override
    public void createDefaultColumnsFromModel() {
        super.createDefaultColumnsFromModel();
        if (hostFit != null) {
            hostFit.reset();
            fitColumns();
        }
    }

    /** Outside a drag, the width the other columns leave goes to Status. */
    @Override
    public void doLayout() {
        if (tableHeader == null || tableHeader.getResizingColumn() == null) {
            int others = 0;
            TableColumn status = null;
            for (int c = 0; c < getColumnCount(); c++) {
                TableColumn col = getColumnModel().getColumn(c);
                if (col.getModelIndex() == ResultsTableModel.STATUS) {
                    status = col;
                } else {
                    others += col.getPreferredWidth();
                }
            }
            if (status != null) {
                status.setPreferredWidth(Math.max(statusWidth, getWidth() - others));
            }
        }
        super.doLayout();
    }

    @Override
    protected JTableHeader createDefaultTableHeader() {
        return new JTableHeader(columnModel) {
            @Override
            public @Nullable String getToolTipText(MouseEvent e) {
                int column = columnAtPoint(e.getPoint());
                return column < 0 ? null : HEADER_TIPS.get(convertColumnIndexToModel(column));
            }
        };
    }

    /** Start here lists its reasons, Change shows the previous counts, Latest breach the breach sources, Status the time of the check. */
    @Override
    public @Nullable String getToolTipText(MouseEvent e) {
        int row = rowAtPoint(e.getPoint());
        int column = columnAtPoint(e.getPoint());
        if (row < 0 || column < 0) {
            return null;
        }
        int modelRow = convertRowIndexToModel(row);
        return switch (convertColumnIndexToModel(column)) {
            case ResultsTableModel.START -> model.startText(modelRow);
            case ResultsTableModel.DB -> model.dbText(modelRow);
            case ResultsTableModel.CHANGE -> model.previousText(modelRow);
            case ResultsTableModel.LATEST -> model.latestText(modelRow);
            case ResultsTableModel.STATUS -> model.statusText(modelRow);
            case ResultsTableModel.TRIAGE -> model.triageText(modelRow);
            default -> null;
        };
    }

    @Override
    public TableCellRenderer getCellRenderer(int row, int column) {
        return renderer;
    }

    /** Community Edition has no Burp issues: the column is removed from the view, the model keeps it. */
    public void hideBurpIssues() {
        for (int c = 0; c < getColumnCount(); c++) {
            TableColumn col = getColumnModel().getColumn(c);
            if (col.getModelIndex() == ResultsTableModel.BURP) {
                removeColumn(col);
                return;
            }
        }
    }

    public int[] selectedModelRows() {
        return Arrays.stream(getSelectedRows()).map(this::convertRowIndexToModel).toArray();
    }

    public List<HostResult> selected() {
        return Arrays.stream(selectedModelRows()).mapToObj(model::rowAt).toList();
    }

    public List<String> selectedHosts() {
        return selected().stream().map(HostResult::host).toList();
    }

    /** Hosts of the rows the filter shows. */
    public Set<String> hosts() {
        Set<String> out = new HashSet<>();
        for (int i = 0; i < model.getRowCount(); i++) {
            out.add(model.rowAt(i).host());
        }
        return out;
    }

    /** Re-reads the store and selects the same hosts again. */
    public void refreshKeepingSelection() {
        Set<String> keep = new HashSet<>(selectedHosts());
        model.refresh();
        select(keep);
    }

    /** Selects exactly these hosts and scrolls to the first of them. */
    public void selectHosts(Set<String> hosts) {
        clearSelection();
        select(hosts);
        int first = getSelectedRow();
        if (first >= 0) {
            scrollRectToVisible(getCellRect(first, 0, true));
        }
    }

    /** Adds runs of rows as single intervals inside one adjusting block, so listeners hear once, not per row. */
    private void select(Set<String> hosts) {
        ListSelectionModel sm = getSelectionModel();
        sm.setValueIsAdjusting(true);
        try {
            int rows = getRowCount();
            int start = -1;
            for (int i = 0; i <= rows; i++) {
                boolean in = i < rows && hosts.contains(model.rowAt(convertRowIndexToModel(i)).host());
                if (in && start < 0) {
                    start = i;
                } else if (!in && start >= 0) {
                    sm.addSelectionInterval(start, i - 1);
                    start = -1;
                }
            }
        } finally {
            sm.setValueIsAdjusting(false);
        }
    }

    /**
     * Colour marks only the Risk word and non-zero Infostealer, Work (High) and Host logins (Medium); zero stays neutral. A
     * recent Latest breach gets a soft background.
     */
    private static final class Renderer extends DefaultTableCellRenderer {

        private final ResultsTableModel model;

        /** "10,016", as in the issue text. */
        private final NumberFormat counts = NumberFormat.getIntegerInstance(Locale.US);

        Renderer(ResultsTableModel model) {
            this.model = model;
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focus, int row,
                int column) {
            int modelColumn = table.convertColumnIndexToModel(column);
            Object shown = switch (value) {
                case Risk r -> r.label();
                case Number n -> counts.format(n);
                case null, default -> value;
            };
            // setBackground is remembered as the unselected colour: forget the last cell's wash.
            setBackground(null);
            super.getTableCellRendererComponent(table, shown, selected, focus, row, column);
            setHorizontalAlignment(COUNT_COLUMNS.contains(modelColumn) ? RIGHT : LEADING);
            if (selected) {
                setForeground(table.getSelectionForeground());
            } else {
                // A breach within the chosen period gets a soft wash; the text colour is picked against it.
                if (modelColumn == ResultsTableModel.LATEST && model.freshBreach(table.convertRowIndexToModel(row))) {
                    setBackground(RiskColors.wash(getBackground(), Risk.MEDIUM));
                }
                // The cell's own background: striped rows differ from the table's.
                Color bg = getBackground();
                Color c = RiskColors.text(colorRisk(value, modelColumn), RiskColors.dark(bg));
                setForeground(RiskColors.readable(c, table.getForeground(), bg));
            }
            return this;
        }

        private static Risk colorRisk(Object value, int column) {
            if (value instanceof Risk r) {
                return r;
            }
            boolean nonZero = value instanceof Number n && n.longValue() != 0;
            return switch (column) {
                case ResultsTableModel.STEALER, ResultsTableModel.WORK -> nonZero ? Risk.HIGH : Risk.NONE;
                case ResultsTableModel.PERSONAL -> nonZero ? Risk.MEDIUM : Risk.NONE;
                default -> Risk.NONE;
            };
        }
    }
}
