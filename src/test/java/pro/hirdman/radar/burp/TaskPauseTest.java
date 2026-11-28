package pro.hirdman.radar.burp;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static pro.hirdman.radar.burp.Fakes.fake;

import burp.api.montoya.burpsuite.TaskExecutionEngine;
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TaskPauseTest {

    static TaskPause of(TaskExecutionEngineState state) {
        return new TaskPause(() -> fake(TaskExecutionEngine.class, Map.of("getState", state)));
    }

    @Test
    void pausedTasksArePaused() {
        assertTrue(of(TaskExecutionEngineState.PAUSED).paused());
        assertFalse(of(TaskExecutionEngineState.RUNNING).paused());
    }

    @Test
    void aStateThatCannotBeReadCountsAsRunning() {
        assertFalse(new TaskPause(() -> {
            throw new UnsupportedOperationException("Community");
        }).paused());
        assertFalse(new TaskPause(() -> fake(TaskExecutionEngine.class, (m, a) -> {
            throw new IllegalStateException(m);
        })).paused());
    }
}
