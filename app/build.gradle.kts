@file:Suppress("UnstableApiUsage")

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Keep this module's output under the repository-root build/ directory.
layout.buildDirectory.set(rootProject.layout.buildDirectory.dir("app"))

val appName = "GhostLock"
val appVersionName = "1.3+sig"

val gitVersionCode = runCatching {
    providers.exec {
        commandLine("git", "rev-list", "--count", "HEAD")
    }.standardOutput.asText.get().trim().toInt()
}.getOrElse {
    logger.warn("git rev-list failed (${it.message}); versionCode falls back to 1")
    1
}

val buildInfoSrc = layout.buildDirectory.dir("generated/source/buildInfo")

val generateBuildInfo = tasks.register("generateBuildInfo") {
    description = "generateBuildInfo"
    val outputDirectory = buildInfoSrc
    outputs.dir(outputDirectory)
    // Always rewrite so the debug UI shows the timestamp of the installed build.
    outputs.upToDateWhen { false }
    doLast {
        val directory = outputDirectory.get().asFile.resolve("io/github/masgzy/ghostlock/vivo")
        directory.mkdirs()
        // CPP-BUILD-02: this task is the only writer of the directory, so any
        // other file is a stale duplicate that must not reach the Kotlin build.
        directory.listFiles()?.forEach { stale -> if (stale.isFile) stale.delete() }
        val timeMillis = System.currentTimeMillis()
        val label = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT)
            .format(Date(timeMillis))
        directory.resolve("BuildInfo.kt").writeText(
            buildString {
                appendLine("package io.github.masgzy.ghostlock.vivo")
                appendLine()
                appendLine("/** Generated per build; shown only by debug builds. */")
                appendLine("object BuildInfo {")
                appendLine("    const val BUILD_TIME_EPOCH_MILLIS: Long = ${timeMillis}L")
                appendLine("    const val BUILD_TIME_LABEL: String = \"$label\"")
                appendLine("}")
            },
        )
    }
}

android {
    namespace = "io.github.masgzy.ghostlock.vivo"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }
    defaultConfig {
        applicationId = "io.github.masgzy.ghostlock.vivo"
        minSdk = 31
        targetSdk = 37
        versionCode = gitVersionCode
        versionName = appVersionName
    }
    androidResources {
        localeFilters += listOf("en", "zh", "pt", "es", "ar")
    }
    testOptions {
        unitTests.isIncludeAndroidResources = true
    }
    sourceSets {
        named("main") {
            kotlin.directories.add(buildInfoSrc.get().asFile.absolutePath)
        }
    }
    val properties = Properties()
    runCatching { properties.load(project.rootProject.file("local.properties").inputStream()) }
    val keystorePath = (properties.getProperty("KEYSTORE_PATH") ?: System.getenv("KEYSTORE_PATH"))?.trim()?.takeIf { it.isNotEmpty() }
    val keystorePwd = properties.getProperty("KEYSTORE_PASS") ?: System.getenv("KEYSTORE_PASS")
    val alias = properties.getProperty("KEY_ALIAS") ?: System.getenv("KEY_ALIAS")
    val pwd = properties.getProperty("KEY_PASSWORD") ?: System.getenv("KEY_PASSWORD")
    val keystoreFile = keystorePath?.let(::file)?.takeIf { it.isFile && it.length() > 0L }
    if (keystoreFile != null) {
        signingConfigs {
            create("release") {
                storeFile = keystoreFile
                storePassword = keystorePwd
                keyAlias = alias
                keyPassword = pwd
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }
    val ciKeystorePath = System.getenv("CI_KEYSTORE_PATH")?.trim()?.takeIf { it.isNotEmpty() }
    val ciKeystorePwd = System.getenv("CI_KEYSTORE_PASSWORD")
    val ciAlias = System.getenv("CI_KEY_ALIAS")
    val ciKeyPwd = System.getenv("CI_KEY_PASSWORD")
    val ciKeystoreFile = ciKeystorePath?.let(::file)?.takeIf { it.isFile && it.length() > 0L }
    if (ciKeystoreFile != null) {
        signingConfigs {
            create("ci") {
                storeFile = ciKeystoreFile
                storePassword = ciKeystorePwd
                keyAlias = ciAlias
                keyPassword = ciKeyPwd
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }
    buildTypes {
        release {
            optimization.enable = true
            vcsInfo.include = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = if (keystoreFile != null) signingConfigs.getByName("release") else null
        }
        debug {
            signingConfig = signingConfigs.getByName("debug")
        }
        create("ci") {
            initWith(getByName("release"))
            applicationIdSuffix = ".ci"
            versionNameSuffix = "-ci"
            matchingFallbacks += listOf("release")
            signingConfig = if (ciKeystoreFile != null) signingConfigs.getByName("ci") else null
        }
    }
    buildFeatures {
        buildConfig = true
        aidl = true
    }
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    // The native exploit runtime is deliberately shipped only for arm64.
    lint {
        disable += "ChromeOsAbiSupport"
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
            excludes += "lib/*/libandroidx.graphics.path.so"
        }
        dex {
            useLegacyPackaging = true
        }
    }
    splits {
        abi {
            isEnable = true
            isUniversalApk = false
            reset()
            include("arm64-v8a")
        }
    }
}

androidComponents {
    onVariants(selector().withBuildType("release")) {
        it.packaging.resources.excludes
            .add("**")
    }
}

base {
    archivesName.set("$appName-v$appVersionName($gitVersionCode)")
}

kotlin {
    jvmToolchain(21)
}

/* Robolectric's LegacyDependencyResolver fetches the android-all SDK jar at
 * test runtime straight from Maven Central via HttpURLConnection — no Gradle
 * retries, no mirror, nothing the CI Gradle cache covers, so a single
 * runner-side network hiccup fails the whole suite (BuiltinProfilesTest
 * classMethod AssertionError <- ExecutionException <- IOException). Resolve
 * the one jar this suite needs — every Robolectric test pins
 * @Config(sdk = [35]) — through Gradle and hand it over via the
 * robolectric.dependency.dir system property: that makes LegacyDependency-
 * Resolver pick LocalDependencyResolver, which reads the jar from disk and
 * never touches the network. When bumping Robolectric or the pinned sdk
 * level, update the version below to match DefaultSdkProvider's mapping
 * (android-all-instrumented "<androidVersion>-robolectric-<build>-i7"). */
val robolectricAndroidAll = configurations.detachedConfiguration(
    dependencies.create("org.robolectric:android-all-instrumented:15-robolectric-13954326-i7"),
)
val syncRobolectricAndroidAll = tasks.register<Sync>("syncRobolectricAndroidAll") {
    description = "Stage the android-all jar for Robolectric's local dependency resolver"
    from(robolectricAndroidAll)
    into(layout.buildDirectory.dir("robolectric-deps"))
}

// The exporter-agreement test compares against the freshly exported .bin set.
tasks.withType<Test>().configureEach {
    dependsOn(":profile-core:exportKernelProfiles")
    dependsOn(syncRobolectricAndroidAll)
    systemProperty(
        "robolectric.dependency.dir",
        layout.buildDirectory.dir("robolectric-deps").get().asFile.absolutePath,
    )
}

tasks.named("preBuild") {
    dependsOn(generateBuildInfo)
}

/* The arm64 native payload is only needed by the tasks that merge/package the
 * APK/AAB. Keeping it off preBuild means pure JVM unit tests
 * (:app:testDebugUnitTest) no longer build the native binaries, so a developer
 * machine without the NDK / aarch64 Rust target can still run them. */
tasks.matching { task ->
    (task.name.startsWith("merge") && task.name.endsWith("JniLibFolders")) ||
        (task.name.startsWith("merge") && task.name.endsWith("NativeLibs"))
}.configureEach {
    dependsOn(rootProject.tasks.named("prepareGhostlockJniLibs"))
    dependsOn(rootProject.tasks.named("prepareGhostlockExtractJniLibs"))
    dependsOn(rootProject.tasks.named("prepareTimerRootJniLibs"))
    dependsOn(rootProject.tasks.named("preparePerfProbeJniLibs"))
    dependsOn(rootProject.tasks.named("prepareWacomProbeJniLibs"))
}

dependencies {
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.foundation:foundation:1.12.1")
    implementation("androidx.compose.material:material-icons-extended:1.7.8")
    implementation("com.typesafe:config:1.4.9")
    implementation("org.apache.commons:commons-compress:1.28.0")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    implementation("top.yukonga.miuix.kmp:miuix-ui:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-nav:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-icons:0.9.4")
    implementation("top.yukonga.miuix.kmp:miuix-preference:0.9.4")
    implementation(project(":profile-core"))

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.17")
    /* Test-only zstd COMPRESSOR for fixtures: the REPLACE_ZSTD decoder the
     * app ships is vendored under data/ota/zstd (patched aircompressor,
     * Apache-2.0) because upstream aircompressor 2.0.x links
     * sun.misc.Unsafe.ARRAY_BYTE_BASE_OFFSET with getstatic, and newer ART
     * builds removed that field — the remote vivo parse died with
     * NoSuchFieldError. Tests compress with this and decode through the
     * vendored patched decoder, the same one the device uses. */
    testImplementation("io.airlift:aircompressor:2.0.2")
}
