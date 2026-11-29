package pro.hirdman.radar.ui;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.event.ActionEvent;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import javax.swing.Action;
import javax.swing.JMenuItem;
import javax.swing.text.BadLocationException;
import org.junit.jupiter.api.Test;
import pro.hirdman.radar.api.ServerEvent.Check;
import pro.hirdman.radar.model.ResultStore;
import pro.hirdman.radar.model.Triage;
import pro.hirdman.radar.model.Triage.Status;

class TriageActionsTest {

    static final String D = "example.com";

    final ResultStore store = new ResultStore();
    final ResultsTableModel model = new ResultsTableModel(store, h -> true);
    final ResultsTable table = new ResultsTable(model);
    final List<String> asked = new ArrayList<>();
    Optional<Triage> answer = Optional.empty();
    final TriageActions actions = new TriageActions(table, store, () -> null, c -> { });

    TriageActionsTest() {
        for (String h : List.of("a.example.com", "b.example.com", "c.example.com")) {
            store.apply(D, new Check(false, h, 0, 0, 0, 0, 0, true, List.of()), Instant.EPOCH);
        }
        model.setDomain(D);
        actions.ask = (current, hosts) -> {
            asked.add(current.status() + "/" + current.note() + "/" + hosts);
            return answer;
        };
    }

    void select(String... hosts) {
        table.selectHosts(java.util.Set.of(hosts));
    }

    Triage triage(String host) {
        return store.host(host).orElseThrow().triage();
    }

    @Test
    void oneRowIsEditedWithItsStatusAndNote() {
        store.triage(List.of("a.example.com"), t -> new Triage(Status.IN_PROGRESS, "first note"));
        select("a.example.com");
        answer = Optional.of(new Triage(Status.DONE, "second note"));
        actions.edit();
        assertEquals(List.of("In progress/first note/1"), asked);
        assertEquals(new Triage(Status.DONE, "second note"), triage("a.example.com"));
        assertEquals(Triage.NONE, triage("b.example.com"));
    }

    @Test
    void cancellingChangesNothing() {
        select("a.example.com");
        actions.edit();
        assertEquals(Triage.NONE, triage("a.example.com"));
    }

    @Test
    void severalRowsGetOnlyTheStatusAndKeepTheirOwnNotes() {
        store.triage(List.of("a.example.com"), t -> new Triage(Status.IN_PROGRESS, "note of a"));
        select("a.example.com", "b.example.com");
        answer = Optional.of(new Triage(Status.IGNORED, "this note is not for several rows"));
        actions.edit();
        assertEquals(2, Integer.parseInt(asked.get(0).substring(asked.get(0).lastIndexOf('/') + 1)));
        assertEquals(new Triage(Status.IGNORED, "note of a"), triage("a.example.com"));
        assertEquals(new Triage(Status.IGNORED, ""), triage("b.example.com"));
        assertEquals(Triage.NONE, triage("c.example.com"));
    }

    @Test
    void theStatusMenuSetsOneStatusOnAllSelectedRowsAndKeepsTheNotes() {
        store.triage(List.of("c.example.com"), t -> new Triage(Status.NEW, "kept"));
        select("b.example.com", "c.example.com");
        assertEquals(List.of("New", "In progress", "Done", "Ignored", "Reported"),
                java.util.Arrays.stream(actions.statusMenu.getMenuComponents()).map(c -> ((JMenuItem) c).getText()).toList());
        ((JMenuItem) actions.statusMenu.getMenuComponent(4)).doClick(0);
        assertEquals(new Triage(Status.REPORTED, ""), triage("b.example.com"));
        assertEquals(new Triage(Status.REPORTED, "kept"), triage("c.example.com"));
        assertEquals(List.of(), asked);
    }

    @Test
    void theItemsFollowTheSelection() {
        actions.prepare();
        assertFalse(actions.editItem.isEnabled());
        assertFalse(actions.statusMenu.isEnabled());
        select("a.example.com");
        actions.prepare();
        assertTrue(actions.editItem.isEnabled());
        assertEquals("Triage and note...", actions.editItem.getText());
        select("a.example.com", "b.example.com");
        actions.prepare();
        assertTrue(actions.statusMenu.isEnabled());
        assertEquals("Triage status of 2 hosts...", actions.editItem.getText());
    }

    @Test
    void f2OpensTheDialogOnlyOnTheTriageCell() {
        select("a.example.com");
        answer = Optional.of(new Triage(Status.DONE, ""));
        Action f2 = table.getActionMap().get("radar.triage");
        table.changeSelection(0, table.convertColumnIndexToView(ResultsTableModel.HOST), false, false);
        f2.actionPerformed(new ActionEvent(table, 0, ""));
        assertEquals(List.of(), asked);
        table.changeSelection(0, table.convertColumnIndexToView(ResultsTableModel.TRIAGE), false, false);
        f2.actionPerformed(new ActionEvent(table, 0, ""));
        assertEquals(1, asked.size());
        assertEquals(Status.DONE, triage("a.example.com").status());
        assertEquals("radar.triage", table.getInputMap(javax.swing.JComponent.WHEN_FOCUSED)
                .get(javax.swing.KeyStroke.getKeyStroke(java.awt.event.KeyEvent.VK_F2, 0)));
    }

    @Test
    void theFormHoldsTheStatusesAndCapsTheNoteAtFiveHundredCharacters() throws BadLocationException {
        TriageDialog.Form form = new TriageDialog.Form(new Triage(Status.REPORTED, "old"), true);
        assertEquals(Status.REPORTED, form.triage().status());
        assertEquals(5, form.statusBox.getItemCount());
        form.noteArea.setText("x".repeat(400));
        form.noteArea.getDocument().insertString(400, "y".repeat(300), null);
        assertEquals(500, form.noteArea.getText().length());
        form.noteArea.setText("z".repeat(700));
        assertEquals(500, form.noteArea.getText().length(), "a paste of more is cut, not refused");
        assertEquals("500 of 500", form.counter.getText());
        form.statusBox.setSelectedItem(Status.DONE);
        assertEquals(Status.DONE, form.triage().status());
        TriageDialog.Form several = new TriageDialog.Form(new Triage(Status.DONE, "note of the first"), false);
        assertFalse(several.noteArea.isEnabled());
        assertEquals("", several.noteArea.getText());
        assertEquals(Status.DONE, several.triage().status());
        assertTrue(java.util.Arrays.stream(((javax.swing.JPanel) several.getComponent(1)).getComponents())
                .anyMatch(c -> c instanceof javax.swing.JLabel l && l.getText().equals("Each host keeps its own note.")));
    }
}
