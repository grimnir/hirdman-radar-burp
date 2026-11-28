package pro.hirdman.radar.burp;

import burp.api.montoya.burpsuite.TaskExecutionEngine;
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState;
import java.util.function.Supplier;

/** Whether the user paused Burp's task execution (Dashboard, Pause). Read once a minute by the traffic drain. */
public final class TaskPause {

    private final Supplier<TaskExecutionEngine> engine;

    public TaskPause(Supplier<TaskExecutionEngine> engine) {
        this.engine = engine;
    }

    /** False when the state cannot be read: the plugin then works as before. */
    public boolean paused() {
        try {
            return engine.get().getState() == TaskExecutionEngineState.PAUSED;
        } catch (RuntimeException e) {
            return false;
        }
    }
}
