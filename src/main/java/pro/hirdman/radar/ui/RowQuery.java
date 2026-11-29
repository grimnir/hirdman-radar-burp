package pro.hirdman.radar.ui;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.jspecify.annotations.Nullable;
import pro.hirdman.radar.api.ServerEvent.BreachSource;
import pro.hirdman.radar.model.HostResult;
import pro.hirdman.radar.model.HostStatus;

/**
 * The search field above the results table. Words are separated by spaces and all must match (AND):
 * <ul>
 * <li>plain text, or {@code host:text}: a part of the host name;
 * <li>{@code stealer>0}, {@code work>=10}: the Infostealer or Work count, with {@code > >= < <= =}; a host that was not checked
 * has no count and matches none;
 * <li>{@code breach>=2025}: the year of the latest breach; a host without a dated breach matches none;
 * <li>{@code scope:in}, {@code scope:out}, {@code login:any}, {@code status:failed}, {@code type:remote}.
 * </ul>
 * Case does not matter. A query that does not parse keeps {@link #error()} and matches every row.
 */
public final class RowQuery {

    /** No terms: every row. */
    public static final RowQuery NONE = new RowQuery(List.of(), null);

    /** Longest search text taken; a longer one is an error, not a slow match. */
    static final int MAX_LENGTH = 200;
    private static final int MAX_DIGITS = 9;

    private final Term[] terms;
    private final @Nullable String error;

    private RowQuery(List<Term> terms, @Nullable String error) {
        this.terms = terms.toArray(new Term[0]);
        this.error = error;
    }

    /** One condition. Hosts are lower case, as are the words of the query. */
    @FunctionalInterface
    private interface Term {
        boolean test(HostResult r, boolean inScope);
    }

    private enum Op {
        GT(">"), GE(">="), LT("<"), LE("<="), EQ("=");

        final String symbol;

        Op(String symbol) {
            this.symbol = symbol;
        }

        boolean test(long a, long b) {
            return switch (this) {
                case GT -> a > b;
                case GE -> a >= b;
                case LT -> a < b;
                case LE -> a <= b;
                case EQ -> a == b;
            };
        }
    }

    /** Never throws: text that does not parse gives a query with an {@link #error()}. */
    public static RowQuery parse(@Nullable String text) {
        if (text == null || text.isBlank()) {
            return NONE;
        }
        if (text.length() > MAX_LENGTH) {
            return failed("The search is too long.");
        }
        Parser parser = new Parser();
        List<Term> terms = new ArrayList<>();
        String lower = text.toLowerCase(Locale.ROOT);
        int n = lower.length();
        int i = 0;
        while (i < n) {
            while (i < n && space(lower.charAt(i))) {
                i++;
            }
            int start = i;
            while (i < n && !space(lower.charAt(i))) {
                i++;
            }
            if (i > start) {
                String token = lower.substring(start, i);
                Term t = parser.term(token);
                if (t == null) {
                    return failed(parser.message);
                }
                terms.add(t);
            }
        }
        return terms.isEmpty() ? NONE : new RowQuery(terms, null);
    }

    private static RowQuery failed(String message) {
        return new RowQuery(List.of(), message);
    }

    private static boolean space(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    public boolean isEmpty() {
        return terms.length == 0;
    }

    /** Why the text did not parse, or null. */
    public @Nullable String error() {
        return error;
    }

    public boolean matches(HostResult r, boolean inScope) {
        for (Term t : terms) {
            if (!t.test(r, inScope)) {
                return false;
            }
        }
        return true;
    }

    /** Reads the words; {@link #message} says what was wrong when {@link #term} returns null. */
    private static final class Parser {

        String message = "";

        @Nullable Term term(String token) {
            int colon = token.indexOf(':');
            int cmp = comparator(token);
            if (colon >= 0 && (cmp < 0 || colon < cmp)) {
                return keyed(token, token.substring(0, colon), token.substring(colon + 1));
            }
            return cmp >= 0 ? compared(token, cmp) : host(token);
        }

        private @Nullable Term keyed(String token, String key, String value) {
            Term t = switch (key) {
                case "host" -> value.isEmpty() ? null : host(value);
                case "scope" -> switch (value) {
                    case "in" -> (r, in) -> in;
                    case "out" -> (r, in) -> !in;
                    default -> null;
                };
                case "login" -> value.equals("any") ? (r, in) -> r.login() != null : null;
                case "status" -> value.equals("failed") ? (r, in) -> r.status() == HostStatus.NOT_CHECKED : null;
                case "type" -> value.equals("remote") ? (r, in) -> isRemote(r) : null;
                default -> null;
            };
            if (t == null) {
                message = "Unknown search term \"" + token + "\".";
            }
            return t;
        }

        private @Nullable Term compared(String token, int at) {
            String field = token.substring(0, at);
            if (!field.equals("stealer") && !field.equals("work") && !field.equals("breach")) {
                message = "Unknown search term \"" + token + "\".";
                return null;
            }
            Op op = null;
            for (Op o : OPS) {
                if (token.startsWith(o.symbol, at)) {
                    op = o;
                    break;
                }
            }
            String digits = token.substring(at + (op == null ? 0 : op.symbol.length()));
            boolean year = field.equals("breach");
            if (op == null || !number(digits) || (year && digits.length() != 4)) {
                message = (year ? "Not a year: \"" : "Not a number: \"") + token + "\".";
                return null;
            }
            Op use = op;
            long value = Long.parseLong(digits);
            return switch (field) {
                case "stealer" -> (r, in) -> r.checked() && use.test(r.stealer(), value);
                case "work" -> (r, in) -> r.checked() && use.test(r.work(), value);
                default -> (r, in) -> {
                    int y = latestYear(r);
                    return y >= 0 && use.test(y, value);
                };
            };
        }
    }

    /** The two-character operators come before their one-character prefixes. */
    private static final Op[] OPS = {Op.GE, Op.LE, Op.GT, Op.LT, Op.EQ};

    private static int comparator(String token) {
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c == '<' || c == '>' || c == '=') {
                return i;
            }
        }
        return -1;
    }

    private static Term host(String part) {
        return (r, in) -> r.host().contains(part);
    }

    private static boolean isRemote(HostResult r) {
        Integer p = r.priority();
        return p != null && p == HostResult.MAX_PRIORITY;
    }

    /** The year of the newest dated breach source, or -1; reads the list in place, so a row costs no allocation. */
    private static int latestYear(HostResult r) {
        List<BreachSource> sources = r.sources();
        int best = -1;
        for (int i = 0; i < sources.size(); i++) {
            String d = sources.get(i).date();
            if (d != null && d.length() >= 4 && digits(d, 4)) {
                best = Math.max(best, Integer.parseInt(d, 0, 4, 10));
            }
        }
        return best;
    }

    private static boolean number(String s) {
        return !s.isEmpty() && s.length() <= MAX_DIGITS && digits(s, s.length());
    }

    /** The first {@code n} characters are ASCII digits. */
    private static boolean digits(String s, int n) {
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
