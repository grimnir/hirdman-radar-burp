package pro.hirdman.radar.format;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;

/**
 * The golden files of the 0.3 formats, under src/test/resources/format. Tests only read them. To change them after a format
 * change, run {@code ./gradlew updateGoldens}, then review the diff of the files. {@code project-0.2.json} is history and is
 * never regenerated, nor are the {@code *-0.1.0.json} and {@code *-0.2.0.json} files: the v0.1.0 and v0.2.0 builds wrote
 * them from one synthetic check.
 */
public final class Goldens {

    static final String DIR = "format/";
    static final Path SOURCE_DIR = Path.of("src/test/resources/format");

    private Goldens() {
    }

    static String read(String name) {
        try (var in = Goldens.class.getClassLoader().getResourceAsStream(DIR + name)) {
            if (in == null) {
                throw new IllegalStateException("Missing golden file " + DIR + name + "; run ./gradlew updateGoldens");
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** What the plugin writes now for each regenerated golden file. */
    static Map<String, String> current() {
        Map<String, String> files = new TreeMap<>();
        files.put("project-0.3.json", FormatSample.project());
        files.put("export-0.3.json", FormatSample.json());
        files.put("export-0.3.csv", FormatSample.csv());
        return files;
    }

    /** Run by the updateGoldens task: the only place that writes the files. */
    public static void main(String[] args) throws IOException {
        Files.createDirectories(SOURCE_DIR);
        for (Map.Entry<String, String> f : current().entrySet()) {
            Files.writeString(SOURCE_DIR.resolve(f.getKey()), f.getValue(), StandardCharsets.UTF_8);
            System.out.println("wrote " + SOURCE_DIR.resolve(f.getKey()));
        }
    }
}
