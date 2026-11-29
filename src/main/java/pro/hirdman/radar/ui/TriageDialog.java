package pro.hirdman.radar.ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.util.Optional;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.text.AttributeSet;
import javax.swing.text.BadLocationException;
import javax.swing.text.DocumentFilter;
import javax.swing.text.PlainDocument;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.model.Triage;

/** The small dialog that sets a host's triage status and note. */
final class TriageDialog {

    private TriageDialog() {
    }

    /**
     * Asks over {@code parent}; empty when cancelled. The note area is disabled for more than one host, and the note of the
     * answer is then to be ignored.
     */
    static Optional<Triage> show(@Nullable Component parent, Consumer<Component> theme, Triage current, int hosts) {
        Form form = new Form(current, hosts == 1);
        theme.accept(form);
        SwingUtilities.invokeLater(() -> (hosts == 1 ? form.noteArea : form.statusBox).requestFocusInWindow());
        int ok = JOptionPane.showConfirmDialog(parent, form, hosts == 1 ? "Triage" : "Triage of " + hosts + " hosts",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        return ok == JOptionPane.OK_OPTION ? Optional.of(form.triage()) : Optional.empty();
    }

    /** A status chooser, and a note area that holds at most {@link Triage#MAX_NOTE} characters. */
    static final class Form extends JPanel {

        final JComboBox<Triage.Status> statusBox = new JComboBox<>(Triage.Status.values());
        final JTextArea noteArea = new JTextArea(5, 40);
        final JLabel counter = new JLabel();

        Form(Triage current, boolean withNote) {
            super(new BorderLayout(0, 6));
            statusBox.setSelectedItem(current.status());
            JLabel statusLabel = new JLabel("Status");
            statusLabel.setLabelFor(statusBox);
            statusLabel.setDisplayedMnemonic('S');
            JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
            top.add(statusLabel);
            top.add(statusBox);
            add(top, BorderLayout.NORTH);
            PlainDocument doc = new PlainDocument();
            doc.setDocumentFilter(new Cap());
            noteArea.setDocument(doc);
            noteArea.setLineWrap(true);
            noteArea.setWrapStyleWord(true);
            noteArea.setText(current.note());
            noteArea.setEnabled(withNote);
            noteArea.putClientProperty("html.disable", Boolean.TRUE);
            JLabel noteLabel = new JLabel("Note, kept in this project only");
            noteLabel.setLabelFor(noteArea);
            noteLabel.setDisplayedMnemonic('N');
            JPanel note = new JPanel(new BorderLayout(0, 4));
            note.add(noteLabel, BorderLayout.NORTH);
            JScrollPane scroll = new JScrollPane(noteArea);
            scroll.setPreferredSize(new Dimension(420, 110));
            note.add(scroll, BorderLayout.CENTER);
            note.add(counter, BorderLayout.SOUTH);
            note.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 0));
            add(note, BorderLayout.CENTER);
            showCount();
            doc.addDocumentListener(new SimpleDocumentListener(this::showCount));
        }

        private void showCount() {
            counter.setText(noteArea.getText().length() + " of " + Triage.MAX_NOTE);
        }

        Triage triage() {
            return new Triage((Triage.Status) java.util.Objects.requireNonNull(statusBox.getSelectedItem()), noteArea.getText());
        }
    }

    /** Cuts what would pass the limit, so a paste of more fills the note instead of being refused. */
    private static final class Cap extends DocumentFilter {

        @Override
        public void insertString(FilterBypass fb, int offset, @Nullable String text, @Nullable AttributeSet attrs)
                throws BadLocationException {
            replace(fb, offset, 0, text, attrs);
        }

        @Override
        public void replace(FilterBypass fb, int offset, int length, @Nullable String text, @Nullable AttributeSet attrs)
                throws BadLocationException {
            int room = Triage.MAX_NOTE - (fb.getDocument().getLength() - length);
            String put = text == null ? "" : text;
            if (put.length() > room) {
                put = room <= 0 ? "" : put.substring(0, room);
            }
            super.replace(fb, offset, length, put, attrs);
        }
    }
}
