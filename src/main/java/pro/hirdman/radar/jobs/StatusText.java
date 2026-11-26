package pro.hirdman.radar.jobs;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import org.jspecify.annotations.Nullable;

/** Every status line of the Jobs strip. */
public final class StatusText {

    static final String SAVED_SCAN = ". Not rescanned: the domain was scanned less than an hour ago, so that scan is shown.";
    /** Tail of a done status for a repeat leak check of a domain. */
    public static final String REPEAT = ". Only new subdomains and failed checks were sent. Tick Rescan to scan again.";

    private StatusText() {
    }

    public static String waiting() {
        return "Waiting in plugin queue";
    }

    /** A job waiting for the one its worker runs. */
    public static String waitingFor(String job) {
        return "Waiting for " + job;
    }

    /** A re-check waiting for its delay. */
    public static String recheckAt(Instant at, ZoneId zone) {
        return "Retry at " + clockTime(at, zone);
    }

    public static String serverQueue(int position, int etaSec) {
        return "Server queue: #" + position + ", about " + span(etaSec);
    }

    public static String lookingForSaved() {
        return "Looking for a saved scan";
    }

    /** How far back the plugin asks for a saved scan; the server's own default. */
    public static final String SAVED_MAX_AGE = "7d";

    /** Done status of a saved scan shown without checking anything; {@code at} is when the scan finished, if known. */
    public static String savedScan(@Nullable Instant at, int hosts, int withLeaks, int newerKept) {
        String from = at == null ? "Saved scan"
                : "Saved scan from " + DateTimeFormatter.ISO_LOCAL_DATE.withZone(ZoneOffset.UTC).format(at);
        String newer = "";
        if (newerKept > 0) {
            newer = ". " + hosts(newerKept) + " checked more recently " + (newerKept == 1 ? "was" : "were") + " left as "
                    + (newerKept == 1 ? "it was" : "they were");
        }
        return from + ", nothing was checked now. " + summary(hosts, withLeaks, 0, 0) + newer + ".";
    }

    /** Done status when the server has no saved scan of the domain: nothing was checked, and a check is one click away. */
    public static String noSavedScan(String domain) {
        return "No saved scan of " + domain + " in the last 7 days. Nothing was checked.";
    }

    /** Whether a done status is {@link #noSavedScan}. */
    public static boolean isNoSavedScan(String status) {
        return status.startsWith("No saved scan of ");
    }

    public static String finding() {
        return "Finding subdomains";
    }

    /** Time left is the unchecked hosts at the server's check rate, rounded up. */
    public static String checking(int checked, int total, double hostsPerSec) {
        String s = "Checking " + checked + " of " + total;
        if (checked >= total || hostsPerSec <= 0) {
            return s;
        }
        return s + ", about " + span((long) Math.ceil((total - checked) / hostsPerSec)) + " left";
    }

    public static String done(int hosts, int withLeaks, int failed, boolean savedScan) {
        return "Done: " + summary(hosts, withLeaks, 0, failed) + (savedScan ? SAVED_SCAN : "");
    }

    public static final String HOURLY_CUT = ". Hourly limit reached: the rest are listed as Not checked yet.";

    /** A scan the server stopped at the hourly limit: its unchecked hosts are not failures. */
    public static String doneAtHourlyLimit(int hosts, int withLeaks, int notCheckedYet, int failed, boolean savedScan) {
        return "Done: " + summary(hosts, withLeaks, notCheckedYet, failed) + (savedScan ? SAVED_SCAN : "");
    }

    /** "120 hosts, 9 with leaks, 40 not checked yet, 3 failed"; zero parts after the leaks are left out. */
    public static String summary(long hosts, long withLeaks, long notCheckedYet, long failed) {
        return count(hosts, "host") + ", " + withLeaks + " with leaks"
                + (notCheckedYet > 0 ? ", " + notCheckedYet + " not checked yet" : "")
                + (failed > 0 ? ", " + failed + " failed" : "");
    }

    /** Where Burp lists the plugin's settings; texts that send the user there get an "Open settings" link. */
    public static final String SETTINGS_PATH = "Settings > Extensions > Hirdman Radar";

    public static boolean namesSettings(String text) {
        return text.contains(SETTINGS_PATH);
    }

    /** No answer from the server: network, proxy, or a certificate a re-signing proxy made. */
    public static String cannotReach(String host) {
        return "Cannot reach " + host + ". The plugin needs internet access, directly or through Burp's upstream proxy."
                + " Behind a proxy that re-signs HTTPS, turn off the certificate check in " + SETTINGS_PATH + ".";
    }

    /** What a domain scan that hit the server's subdomain limit checked; {@code listed}: the rest are in the table. */
    public static String largePerimeter(int checked, int discovered, boolean listed) {
        return "the " + checked + " most important of " + discovered + " subdomains were checked"
                + (listed ? "; the rest are listed as Not checked yet." : ".");
    }

    /** Tail of a done status: hosts a plain check left out because they were checked in the last 24 h. */
    public static String skipped(int n) {
        if (n == 0) {
            return "";
        }
        return ". " + hosts(n) + " checked in the last 24 h " + (n == 1 ? "was" : "were") + " skipped.";
    }

    /** Status of a host check that sent nothing because every host was checked in the last 24 h. */
    public static String allFresh(int n) {
        return n == 1
                ? "Nothing sent: the host was checked in the last 24 h. Use Check again to check it anyway."
                : "Nothing sent: all " + hosts(n) + " were checked in the last 24 h. Use Check again to check them anyway.";
    }

    /** Status of a repeat leak check of a domain that found nothing to send. */
    public static String nothingNew(String domain) {
        return "Nothing new for " + domain + ": no new subdomains, and every host was checked in the last 24 h."
                + " Tick Rescan to scan again.";
    }

    public static String doneFound(int hosts) {
        return "Done: " + hosts(hosts);
    }

    public static String retrying(String reason, Duration after, int attempt, int maxAttempts) {
        return reason + ". Retrying in " + span(after) + ", attempt " + attempt + " of " + maxAttempts + ".";
    }

    public static String rateLimited(Duration after) {
        return "Rate limited by the server. Waiting " + span(after) + ".";
    }

    /** The moment, not the time left: the line is set once and stays right however long the job waits. */
    public static String hourlyLimit(Instant at, ZoneId zone) {
        return "Hourly limit reached. Continues at " + clockTime(at, zone) + ".";
    }

    public static String busy(Duration after) {
        return "Busy with other jobs from your address. Waiting " + span(after) + ".";
    }

    /** HTTP 401: the server takes no keyless checks at the moment. */
    public static String notTakingChecks() {
        return "The radar server is not taking checks right now. Try again later.";
    }

    public static String failed(@Nullable String reason) {
        return "Failed: " + reason;
    }

    public static String cancelled() {
        return "Cancelled";
    }

    static String hosts(int n) {
        return count(n, "host");
    }

    public static String count(long n, String noun) {
        return n + " " + noun + (n == 1 ? "" : "s");
    }

    /** Hours and minutes in the user's time zone; the job goes on within that minute. */
    private static String clockTime(Instant at, ZoneId zone) {
        return DateTimeFormatter.ofPattern("HH:mm").withZone(zone).format(at);
    }

    private static String span(Duration d) {
        return span((long) Math.ceil(d.toMillis() / 1000.0));
    }

    /** Seconds under two minutes, whole minutes rounded up from there. */
    private static String span(long seconds) {
        return seconds < 120 ? seconds + " s" : (long) Math.ceil(seconds / 60.0) + " min";
    }
}
