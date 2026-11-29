import net.ltgt.gradle.errorprone.CheckSeverity
import net.ltgt.gradle.errorprone.errorprone
import org.gradle.api.file.RegularFile

plugins {
    java
    jacoco
    id("org.cyclonedx.bom") version "3.6.1"
    id("net.ltgt.errorprone") version "5.2.0"
}

group = "pro.hirdman"
version = "0.3.0"

repositories {
    mavenCentral()
}

// One compiler for every build, so the same commit gives the same jar.
java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
        vendor = JvmVendorSpec.ADOPTIUM
    }
}

// 2026.7 is the minimum Burp version. -Pmontoya=<version> builds against another one without changing it
// (the weekly check in CI uses it to find new deprecations).
val montoya = "net.portswigger.burp.extensions:montoya-api:" +
    providers.gradleProperty("montoya").getOrElse("2026.7")

dependencies {
    // Burp provides the Montoya API at runtime, so it stays out of the jar.
    compileOnly(montoya)
    testImplementation(montoya)
    implementation("com.google.code.gson:gson:2.15.0")

    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")

    // Checks at compile time only: nothing of them goes into the jar.
    errorprone("com.google.errorprone:error_prone_core:2.53.0")
    errorprone("com.uber.nullaway:nullaway:0.14.4")
    compileOnly("org.jspecify:jspecify:1.0.1")
    testCompileOnly("org.jspecify:jspecify:1.0.1")
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 21
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all,-serial", "-Werror"))
    // Error Prone warnings fail the build through -Werror. Null is a value only where @Nullable says so.
    options.errorprone {
        check("NullAway", CheckSeverity.ERROR)
        option("NullAway:AnnotatedPackages", "pro.hirdman.radar")
        // Boolean.TRUE reads clearer than a boxed literal where Swing and JUnit take an Object.
        disable("BooleanLiteral")
    }
}

// Tests pass null on purpose to check the guards, so NullAway reads main code only. Their durations mirror the
// server's seconds, and the Burp fakes compare by identity.
tasks.compileTestJava {
    options.errorprone.disable("NullAway", "CanonicalDuration", "ReferenceEquality")
}

tasks.processResources {
    val pluginVersion = project.version.toString()
    inputs.property("version", pluginVersion)
    filesMatching("radar-version.properties") {
        expand("version" to pluginVersion)
    }
}

tasks.test {
    useJUnitPlatform()
    // -PtestJava=25 runs the tests on a newer JDK; the classes are still built by the toolchain.
    providers.gradleProperty("testJava").orNull?.let { v ->
        javaLauncher = javaToolchains.launcherFor { languageVersion = JavaLanguageVersion.of(v) }
    }
    // A dialog in a test fails it instead of opening a window on the developer's screen.
    systemProperty("java.awt.headless", "true")
    // Rule tests read the sources and READMEs, so a comment change reruns them.
    inputs.dir("src/main").withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.files(fileTree("docs")).withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.files(fileTree(".") { include("README*.md") }).withPathSensitivity(PathSensitivity.RELATIVE)
}

// Gson's Error Prone annotations are for compilers only (Gson marks them optional), so neither the jar
// nor the tests carry them and the tests run Gson as Burp does.
configurations.runtimeClasspath { exclude(group = "com.google.errorprone", module = "error_prone_annotations") }
configurations.testRuntimeClasspath { exclude(group = "com.google.errorprone", module = "error_prone_annotations") }

tasks.jar {
    archiveBaseName = "hirdman-radar"
    // A second copy of a file is a build error, not a silent pick.
    duplicatesStrategy = DuplicatesStrategy.FAIL
    manifest {
        attributes(
            "Implementation-Title" to "Hirdman Radar",
            "Implementation-Version" to project.version,
            "Implementation-Vendor" to "HIRDMAN",
        )
    }
    // Gson goes inside the jar: Burp loads a single file.
    from(configurations.runtimeClasspath.map { cp -> cp.map { zipTree(it) } }) {
        exclude("META-INF/MANIFEST.MF", "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA", "**/module-info.class")
    }
    // The bundled libraries' licenses travel with them; update the notice when their versions change.
    from("THIRD-PARTY-NOTICES.txt") { into("META-INF") }
    from("licenses") { into("META-INF/licenses") }
}

jacoco {
    toolVersion = "0.8.16"
}

// Coverage report only, no threshold: ./gradlew test jacocoTestReport
tasks.jacocoTestReport {
    reports {
        xml.required = true
        html.required = true
    }
}

// Software bill of materials of what goes into the jar: ./gradlew cyclonedxDirectBom
// (build/reports/cyclonedx-direct/bom.json). Runtime classpath only, JSON only. It keeps its serial number:
// the release's SBOM attestation takes no CycloneDX file without one.
tasks.cyclonedxDirectBom {
    includeConfigs = listOf("runtimeClasspath")
    includeBuildSystem = false
    xmlOutput.convention(null as RegularFile?)
}

// Mutation testing of the pure logic is opt in: ./gradlew -Pmutation pitest (settings in gradle/pitest.gradle.kts).
// Its plugin still calls an API that Gradle 11 removes, so the normal build leaves it out.
if (providers.gradleProperty("mutation").isPresent) {
    apply(from = "gradle/pitest.gradle.kts")
}

// Rewrites the golden files of the formats from the current code; review the diff of src/test/resources/format after.
tasks.register<JavaExec>("updateGoldens") {
    group = "verification"
    description = "Regenerates src/test/resources/format from the current writers."
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass = "pro.hirdman.radar.format.Goldens"
}

// Rewrites src/test/resources/api-v1 from the json examples of the server's API document (its main branch):
// ./gradlew updateContract -PserverRepo=<path of the server checkout>. Review the diff and SOURCE.txt after.
tasks.register<JavaExec>("updateContract") {
    group = "verification"
    description = "Regenerates src/test/resources/api-v1 from the server's docs/api-v1.md on its main branch."
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass = "pro.hirdman.radar.api.ContractFixtures"
    providers.gradleProperty("serverRepo").orNull?.let { args(it) }
}
