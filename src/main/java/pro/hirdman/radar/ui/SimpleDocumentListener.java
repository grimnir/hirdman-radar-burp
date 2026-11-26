package pro.hirdman.radar.ui;

import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

/** A document listener that runs one action on any change. */
final class SimpleDocumentListener implements DocumentListener {

    private final Runnable changed;

    SimpleDocumentListener(Runnable changed) {
        this.changed = changed;
    }

    @Override
    public void insertUpdate(DocumentEvent e) {
        changed.run();
    }

    @Override
    public void removeUpdate(DocumentEvent e) {
        changed.run();
    }

    @Override
    public void changedUpdate(DocumentEvent e) {
        changed.run();
    }
}
