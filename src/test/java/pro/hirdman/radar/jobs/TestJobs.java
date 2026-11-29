package pro.hirdman.radar.jobs;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import pro.hirdman.radar.Threads;

/** Jobs in a given state for UI tests, outside any queue. */
public final class TestJobs {

    /** The plugin's shared timer stands in one daemon thread for all tests; no test shuts it down. */
    private static final ScheduledExecutorService TIMER = Executors.newSingleThreadScheduledExecutor(Threads.daemon("test-timer"));

    private TestJobs() {
    }

    public static ScheduledExecutorService timer() {
        return TIMER;
    }

    public static Job job(JobKind kind, String domain, List<String> hosts, JobState state, String status) {
        Job j = new Job(kind, domain, hosts, false, false, x -> { });
        j.update(state, status);
        return j;
    }

    /** Sets how many sources did not answer, as a finished run would. */
    public static void silent(Job j, int sources) {
        j.silentSources(sources);
    }

    public static void update(Job j, JobState state, String status) {
        j.update(state, status);
    }

    public static void pause(Job j, Duration d) throws InterruptedException {
        j.pause(d);
    }

    public static Job recheck(List<String> hosts) {
        return new Job(JobKind.CHECK_HOSTS, null, hosts, false, true, x -> { });
    }
}
