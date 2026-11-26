package pro.hirdman.radar.jobs;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

/** Every order of the call ending and the wait being abandoned hands a late answer over exactly once. */
class LateAnswerTest {

    final List<String> given = new CopyOnWriteArrayList<>();
    final JobRunner.LateAnswer<String> late = new JobRunner.LateAnswer<>(given::add);

    @Test
    void anAnswerThatCameJustBeforeTheWaitWasAbandonedIsHandedOver() {
        // The call returned and saw no abandon yet; the task had not stored its result when the cancel came.
        late.answered("j9");
        assertEquals(List.of(), given, "nothing while the run still waits for it");
        late.abandon();
        assertEquals(List.of("j9"), given);
    }

    @Test
    void anAnswerThatComesAfterTheWaitWasAbandonedIsHandedOver() {
        late.abandon();
        assertEquals(List.of(), given);
        late.answered("j9");
        assertEquals(List.of("j9"), given);
    }

    @Test
    void anAnswerIsHandedOverOnce() {
        late.abandon();
        late.answered("j9");
        late.abandon();
        late.answered("j9");
        assertEquals(List.of("j9"), given);
    }

    @Test
    void aCallThatWasNotAbandonedHandsNothingOver() {
        late.answered("j9");
        assertEquals(List.of(), given);
    }
}
