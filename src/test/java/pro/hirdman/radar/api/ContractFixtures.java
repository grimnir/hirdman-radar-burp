package pro.hirdman.radar.api;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Pulls the json examples out of the server's API document into src/test/resources/api-v1, so the plugin's parsers are
 * tested on what the document shows. Run by {@code ./gradlew updateContract -PserverRepo=<path of the server checkout>};
 * the document is read from the main branch of that repository, never from its working copy.
 *
 * <p>Only examples that are valid JSON become files; the others (they use an ellipsis for omitted parts) are listed in
 * SOURCE.txt. The files hold no real data: an email address is replaced, and a block with anything else that looks like
 * a secret, an address or a foreign host stops the run, so it is fixed by hand before anything is committed.
 */
public final class ContractFixtures {

    static final Path DIR = Path.of("src/test/resources/api-v1");
    static final String SUBSTITUTE_EMAIL = "user@example.com";

    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern IPV4 = Pattern.compile("\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b");
    private static final Pattern LONG_HEX = Pattern.compile("[0-9a-fA-F]{32,}");
    private static final Pattern SECRETISH = Pattern.compile("(?:api[_-]?key|secret|token|bearer|password)\\s*[:=]\\s*\\S", Pattern.CASE_INSENSITIVE);
    private static final Pattern HOST = Pattern.compile("\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.[a-z]{2,}\\b", Pattern.CASE_INSENSITIVE);
    private static final List<String> OK_HOSTS = List.of("example.com", "example.org", "example.net", "hirdman.pro", "github.com");
    private static final Gson PRETTY = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().serializeNulls().create();

    private ContractFixtures() {
    }

    /** One example: the file name (without .json), where it stood in the document, and its content. */
    record Fixture(String name, int line, JsonObject json) {
    }

    /** What a document gives: the fixtures, the examples that are not valid JSON, and how many emails were replaced. */
    record Extracted(List<Fixture> fixtures, List<String> skipped, int emails) {
    }

    /** Run by the updateContract task. */
    public static void main(String[] args) throws IOException, InterruptedException {
        if (args.length != 1) {
            System.err.println("Usage: ./gradlew updateContract -PserverRepo=<path of the server checkout>");
            System.exit(2);
        }
        String document = mainBranchDocument(Path.of(args[0]));
        String hash = sha256(document);
        Extracted x = extract(document);
        Files.createDirectories(DIR);
        try (var old = Files.list(DIR)) {
            for (Path p : old.filter(f -> f.toString().endsWith(".json")).toList()) {
                Files.delete(p);
            }
        }
        for (Fixture f : x.fixtures()) {
            Files.writeString(DIR.resolve(f.name() + ".json"), PRETTY.toJson(f.json()) + "\n", StandardCharsets.UTF_8);
        }
        Path source = DIR.resolve("SOURCE.txt");
        String before = Files.exists(source) ? Files.readString(source, StandardCharsets.UTF_8) : "";
        String text = sourceNote(hash, x);
        Files.writeString(source, text, StandardCharsets.UTF_8);
        System.out.println("wrote " + x.fixtures().size() + " fixtures to " + DIR);
        System.out.println(before.equals(text) ? "the document is the one the fixtures came from"
                : "the document changed since the last run: review the diff of " + DIR);
    }

    static String sourceNote(String hash, Extracted x) {
        StringBuilder b = new StringBuilder();
        b.append("The json examples of docs/api-v1.md on the main branch of the server repository.\n");
        b.append("Regenerate with: ./gradlew updateContract -PserverRepo=<path of the server checkout>\n");
        b.append("sha256 ").append(hash).append('\n');
        b.append("emails replaced: ").append(x.emails()).append('\n');
        for (Fixture f : x.fixtures()) {
            b.append("fixture ").append(f.name()).append(" (document line ").append(f.line()).append(")\n");
        }
        for (String s : x.skipped()) {
            b.append("skipped, not valid JSON: ").append(s).append('\n');
        }
        return b.toString();
    }

    private static String mainBranchDocument(Path repo) throws IOException, InterruptedException {
        Process p = new ProcessBuilder("git", "-C", repo.toString(), "show", "main:docs/api-v1.md")
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (p.waitFor() != 0) {
            throw new IOException("git show main:docs/api-v1.md failed in " + repo);
        }
        return out;
    }

    static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Reads every json block; a name comes from the heading above the block. */
    static Extracted extract(String markdown) {
        List<Fixture> fixtures = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        Map<String, Integer> uses = new TreeMap<>();
        int[] emails = {0};
        String heading = "document";
        List<String> lines = markdown.lines().toList();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.startsWith("```")) {
                int start = i;
                StringBuilder block = new StringBuilder();
                while (++i < lines.size() && !lines.get(i).startsWith("```")) {
                    block.append(lines.get(i)).append('\n');
                }
                if (!line.strip().equals("```json")) {
                    continue;
                }
                String base = slug(heading);
                int n = uses.merge(base, 1, Integer::sum);
                String name = n == 1 ? base : base + "-" + n;
                JsonObject json = strictObject(block.toString());
                if (json == null) {
                    skipped.add(name + " (document line " + (start + 1) + ")");
                    continue;
                }
                emails[0] += replaceEmails(json);
                check(name, json);
                fixtures.add(new Fixture(name, start + 1, json));
            } else if (line.startsWith("#")) {
                heading = line.replaceFirst("^#+\\s*", "");
            }
        }
        return new Extracted(fixtures, skipped, emails[0]);
    }

    static String slug(String heading) {
        String s = heading.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("^-+|-+$", "");
        return s.length() > 60 ? s.substring(0, 60).replaceAll("-+$", "") : s;
    }

    private static JsonObject strictObject(String text) {
        try {
            JsonReader reader = new JsonReader(new StringReader(text));
            reader.setStrictness(Strictness.STRICT);
            JsonElement e = JsonParser.parseReader(reader);
            return e.isJsonObject() ? e.getAsJsonObject() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Replaces email addresses in every string value; returns how many. */
    private static int replaceEmails(JsonElement e) {
        int count = 0;
        if (e.isJsonObject()) {
            for (Map.Entry<String, JsonElement> m : e.getAsJsonObject().entrySet()) {
                JsonElement v = m.getValue();
                if (v.isJsonPrimitive() && v.getAsJsonPrimitive().isString()) {
                    String s = v.getAsString();
                    if (EMAIL.matcher(s).find()) {
                        m.setValue(new com.google.gson.JsonPrimitive(EMAIL.matcher(s).replaceAll(SUBSTITUTE_EMAIL)));
                        count++;
                    }
                } else {
                    count += replaceEmails(v);
                }
            }
        } else if (e.isJsonArray()) {
            JsonArray a = e.getAsJsonArray();
            for (int i = 0; i < a.size(); i++) {
                JsonElement v = a.get(i);
                if (v.isJsonPrimitive() && v.getAsJsonPrimitive().isString()) {
                    String s = v.getAsString();
                    if (EMAIL.matcher(s).find()) {
                        a.set(i, new com.google.gson.JsonPrimitive(EMAIL.matcher(s).replaceAll(SUBSTITUTE_EMAIL)));
                        count++;
                    }
                } else {
                    count += replaceEmails(v);
                }
            }
        }
        return count;
    }

    /** Stops on anything that is not a neutral example value. */
    private static void check(String name, JsonElement e) {
        if (e.isJsonObject()) {
            e.getAsJsonObject().entrySet().forEach(m -> {
                check(name, new com.google.gson.JsonPrimitive(m.getKey()));
                check(name, m.getValue());
            });
        } else if (e.isJsonArray()) {
            e.getAsJsonArray().forEach(v -> check(name, v));
        } else if (e.isJsonPrimitive() && e.getAsJsonPrimitive().isString()) {
            String s = e.getAsString();
            if (EMAIL.matcher(s.replace(SUBSTITUTE_EMAIL, "")).find() || IPV4.matcher(s).find() || LONG_HEX.matcher(s).find()
                    || SECRETISH.matcher(s).find()) {
                throw new IllegalStateException("fixture " + name + " holds a value that looks like real data; "
                        + "drop it from the example by hand: " + s);
            }
            var hosts = HOST.matcher(s);
            while (hosts.find()) {
                String h = hosts.group().toLowerCase(Locale.ROOT);
                if (OK_HOSTS.stream().noneMatch(ok -> h.equals(ok) || h.endsWith("." + ok))) {
                    throw new IllegalStateException("fixture " + name + " names a host that is not an example: " + h);
                }
            }
        }
    }
}
