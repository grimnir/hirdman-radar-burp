package pro.hirdman.radar.model;

import java.util.Locale;
import org.jspecify.annotations.Nullable;

/**
 * The reviewer's own status and note for a host, kept with the row in the project. It never leaves Burp: no server call, no
 * issue, Organizer, Repeater or Proxy note carries it.
 */
public record Triage(Status status, String note) {

    /** The statuses of Burp's Organizer, without Postponed. */
    public enum Status {
        NEW("New"),
        IN_PROGRESS("In progress"),
        DONE("Done"),
        IGNORED("Ignored"),
        REPORTED("Reported");

        private final String label;

        Status(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        /** The lower-case word of the JSON export. */
        public String code() {
            return name().toLowerCase(Locale.ROOT);
        }

        /** The status saved under {@code name} ({@link #name()}); anything else, from a later plugin or a damaged file, is New. */
        public static Status parse(@Nullable String name) {
            for (Status s : values()) {
                if (s.name().equals(name)) {
                    return s;
                }
            }
            return NEW;
        }

        /** The status of an export's lower-case code, or empty when it is none. */
        public static java.util.Optional<Status> byCode(@Nullable String code) {
            for (Status s : values()) {
                if (s.code().equals(code)) {
                    return java.util.Optional.of(s);
                }
            }
            return java.util.Optional.empty();
        }

        @Override
        public String toString() {
            return label;
        }
    }

    /** The longest note kept. */
    public static final int MAX_NOTE = 500;
    /** A host nobody has looked at: New, no note. */
    public static final Triage NONE = new Triage(Status.NEW, "");

    /** Line ends become one line feed, other control characters go, the ends are trimmed and the note is cut at the limit. */
    public Triage {
        note = tidy(note);
    }

    private static String tidy(String text) {
        StringBuilder b = new StringBuilder(Math.min(text.length(), MAX_NOTE + 2));
        String s = text.replace("\r\n", "\n").replace('\r', '\n');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= ' ' || c == '\n' || c == '\t') {
                b.append(c);
            }
        }
        String out = b.toString().strip();
        if (out.length() <= MAX_NOTE) {
            return out;
        }
        int end = Character.isHighSurrogate(out.charAt(MAX_NOTE - 1)) ? MAX_NOTE - 1 : MAX_NOTE;
        return out.substring(0, end).stripTrailing();
    }

    /** New with no note: such a row writes nothing to the project. */
    public boolean isDefault() {
        return status == Status.NEW && note.isEmpty();
    }
}
