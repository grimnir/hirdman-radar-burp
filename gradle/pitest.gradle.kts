import info.solidsoft.gradle.pitest.PitestPlugin
import info.solidsoft.gradle.pitest.PitestPluginExtension

buildscript {
    repositories {
        gradlePluginPortal()
    }
    dependencies {
        classpath("info.solidsoft.gradle.pitest:gradle-pitest-plugin:1.19.0")
    }
}

// Applied by build.gradle.kts for -Pmutation only: ./gradlew -Pmutation pitest (report in build/reports/pitest).
// Swing and thread code is left out: its mutants time out or need a screen.
apply<PitestPlugin>()

configure<PitestPluginExtension> {
    pitestVersion = "1.30.2"
    junit5PluginVersion = "1.2.3"
    targetClasses = listOf(
        "pro.hirdman.radar.model.*",
        "pro.hirdman.radar.issues.*",
        "pro.hirdman.radar.menu.*",
        "pro.hirdman.radar.traffic.*",
        "pro.hirdman.radar.export.*",
        "pro.hirdman.radar.api.*",
        "pro.hirdman.radar.config.*",
        "pro.hirdman.radar.jobs.RetryPolicy*",
        "pro.hirdman.radar.jobs.StatusText",
        "pro.hirdman.radar.Version*",
        "pro.hirdman.radar.ui.ScopeCheck",
    )
    targetTests = listOf(
        "pro.hirdman.radar.model.*",
        "pro.hirdman.radar.issues.*",
        "pro.hirdman.radar.menu.*",
        "pro.hirdman.radar.traffic.*",
        "pro.hirdman.radar.export.*",
        "pro.hirdman.radar.api.*",
        "pro.hirdman.radar.config.*",
        "pro.hirdman.radar.jobs.RetryPolicyTest",
        "pro.hirdman.radar.jobs.StatusTextTest",
        "pro.hirdman.radar.VersionTest",
        "pro.hirdman.radar.ui.ScopeCheckTest",
    )
    jvmArgs = listOf("-Djava.awt.headless=true")
    outputFormats = listOf("HTML", "XML")
    timestampedReports = false
}
