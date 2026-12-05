import java.util.Properties

plugins {
    id("com.android.application") version "9.1.0" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.20" apply false
    id("org.jetbrains.kotlin.jvm") version "2.4.20" apply false
}

private fun localProperties(): Properties = Properties().also { properties ->
    val propertiesFile = rootProject.file("local.properties")
    if (propertiesFile.isFile) {
        propertiesFile.inputStream().use(properties::load)
    }
}

private fun ondkHome(): String? =
    System.getenv("ONDK_HOME")?.takeIf(String::isNotBlank)
        ?: localProperties().getProperty("ondk.dir")?.takeIf(String::isNotBlank)

private fun useOndk(): Boolean = !ondkHome().isNullOrBlank()

private fun resolveNdkDir(): String {
    val ondk = ondkHome()
    if (ondk != null) return ondk

    val properties = localProperties()
    val ndkEnvironment = System.getenv("ANDROID_NDK_HOME")
        ?: System.getenv("ANDROID_NDK_ROOT")
    if (!ndkEnvironment.isNullOrBlank()) return ndkEnvironment

    properties.getProperty("ndk.dir")?.takeIf(String::isNotBlank)?.let { return it }

    val sdkDir = properties.getProperty("sdk.dir") ?: System.getenv("ANDROID_HOME")
    if (!sdkDir.isNullOrBlank()) {
        val ndkRoot = File(sdkDir, "ndk")
        val versions = ndkRoot.listFiles()
            ?.filter(File::isDirectory)
            ?.map(File::getName)
            ?.sorted()
            .orEmpty()
        if (versions.isNotEmpty()) return File(ndkRoot, versions.last()).absolutePath
    }

    throw GradleException("NDK not found; set ANDROID_NDK_HOME or ndk.dir in local.properties")
}

private data class NdkTools(val clang: String, val ar: String)

private fun resolveCargoExecutable(): String {
    val cargoOnPath = System.getenv("PATH")
        .orEmpty()
        .split(File.pathSeparator)
        .asSequence()
        .map { File(it, "cargo") }
        .firstOrNull { it.isFile && it.canExecute() }
    if (cargoOnPath != null) return cargoOnPath.absolutePath

    val cargoInRustupHome = File(System.getProperty("user.home"), ".cargo/bin/cargo")
    return if (cargoInRustupHome.isFile && cargoInRustupHome.canExecute()) {
        cargoInRustupHome.absolutePath
    } else {
        "cargo"
    }
}

private fun extractNdkTools(): NdkTools {
    val ndk = resolveNdkDir()
    val osName = System.getProperty("os.name").lowercase()
    val isWindows = osName.contains("windows")
    val prebuilt = when {
        isWindows -> "windows-x86_64"
        osName.contains("mac") -> "darwin-x86_64"
        else -> "linux-x86_64"
    }
    val binDir = File(ndk, "toolchains/llvm/prebuilt/$prebuilt/bin")
    return NdkTools(
        clang = File(
            binDir,
            if (isWindows) "aarch64-linux-android34-clang.cmd" else "aarch64-linux-android34-clang",
        ).absolutePath,
        ar = File(binDir, if (isWindows) "llvm-ar.exe" else "llvm-ar").absolutePath,
    )
}

// Every module's output lives under the root build/ directory (native,
// host-test, extract, kernel-profiles, app). Delete the whole tree here so a
// single root `clean` resets all of them.
tasks.register<Delete>("clean") {
    description = "Delete the root build/ directory (all module outputs)."
    delete(layout.buildDirectory)
}

tasks.register<Exec>("buildGhostlockNative") {
    description = "buildGhostlockNative"
    workingDir(file("src"))
    commandLine("make", "ghostlock")
    val ndk = resolveNdkDir()
    environment("ANDROID_NDK_HOME", ndk)
    environment("NDK_ROOT", ndk)
    inputs.files(
        fileTree("src") { include("**/*.c", "**/*.h", "**/*.cpp", "**/*.hpp") },
        file("src/Makefile"),
    )
    outputs.file(file("build/native/ghostlock"))
}

tasks.register<Copy>("prepareGhostlockJniLibs") {
    description = "prepareGhostlockJniLibs"
    dependsOn("buildGhostlockNative")
    from("build/native/ghostlock")
    into("app/src/main/jniLibs/arm64-v8a")
    rename { "libghostlock.so" }
    /* Strip only the packaged copy: static libc++ carries its DWARF into the
     * binary, while the top-level ghostlock keeps its symbols for the
     * disassembly comparisons. Paths are captured as plain strings so the
     * configuration cache can serialize this task. */
    val stripPath = File(extractNdkTools().clang)
        .resolveSibling("llvm-strip").absolutePath
    val packagedPath = File(rootDir, "app/src/main/jniLibs/arm64-v8a/libghostlock.so").absolutePath
    doLast {
        val code = ProcessBuilder(stripPath, "--strip-all", packagedPath)
            .inheritIO()
            .start()
            .waitFor()
        check(code == 0) { "llvm-strip failed with $code" }
    }
}

tasks.register<Exec>("buildGhostlockExtract") {
    description = "buildGhostlockExtract"
    val tools = extractNdkTools()
    val isOndk = useOndk()
    val command = mutableListOf(resolveCargoExecutable())
    if (isOndk) command += "+ondk"
    command += listOf("build", "--release", "--target", "aarch64-linux-android")
    if (isOndk) {
        command += listOf("-Z", "build-std=std,panic_abort")
        command += listOf("-Z", "build-std-features=optimize_for_size")
    }
    workingDir(rootProject.file("tools/extract_rs"))
    commandLine(command)
    environment("CC_aarch64_linux_android", tools.clang)
    environment("AR_aarch64_linux_android", tools.ar)
    environment("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", tools.clang)
    environment("RUSTFLAGS", "-C force-unwind-tables=no -C link-arg=-Wl,--icf=all")
    if (isOndk) environment("RUSTC_BOOTSTRAP", "1")
    inputs.files(
        fileTree("tools/extract_rs/src") { include("**/*.rs") },
        file("tools/extract_rs/Cargo.toml"),
        file("tools/extract_rs/Cargo.lock"),
    )
    inputs.property("useOndk", isOndk)
    outputs.file(file("build/extract/aarch64-linux-android/release/ghostlock-extract"))
}

tasks.register<Copy>("prepareGhostlockExtractJniLibs") {
    description = "prepareGhostlockExtractJniLibs"
    dependsOn("buildGhostlockExtract")
    from("build/extract/aarch64-linux-android/release/ghostlock-extract")
    into("app/src/main/jniLibs/arm64-v8a")
    rename { "libextract.so" }
}

// The vendored TimerRoot core (third_party/timerroot): built as a static PIE
// executable named libtimerroot.so so the APK packaging extracts it; the
// Shizuku runner stages it to /data/local/tmp and execs it. Kernel-specific
// numbers come from the extended ic-syms table at run time.
tasks.register<Exec>("buildTimerRootNative") {
    description = "Build the vendored TimerRoot core (libtimerroot.so)"
    val tools = extractNdkTools()
    workingDir(rootProject.file("third_party/timerroot"))
    commandLine(
        "sh", "build.sh",
        rootProject.file("build/native/libtimerroot.so").absolutePath,
        "pd2571",
    )
    environment("CC", tools.clang)
    environment("ANDROID_NDK_HOME", resolveNdkDir())
    inputs.files(
        fileTree("third_party/timerroot") { include("*.c", "*.h", "build.sh") },
    )
    outputs.file(file("build/native/libtimerroot.so"))
    /* Strip in place: this task's output is uploaded verbatim as the release
     * `libtimerroot.so` asset. Without the strip the asset kept its full
     * DWARF + .symtab (9.3 MB vs 1.0 MB) while the APK packaged a stripped
     * copy, and users concluded the "8 MB release so" differed from the
     * "998 KB bundled one" — the two were the same compile, the release copy
     * merely unstripped. CI's own strip step runs before Gradle, and in a
     * fresh CI workspace this task is never UP-TO-DATE (no prior task
     * history), so it re-runs build.sh and would overwrite the stripped
     * file. Stripping here makes build/native always match the packaged
     * binary byte-for-byte, whatever path built it. Paths are captured as
     * plain strings for the configuration cache, mirroring the jniLibs
     * strips below. */
    val stripPath = File(extractNdkTools().clang)
        .resolveSibling("llvm-strip").absolutePath
    val output = File(rootDir, "build/native/libtimerroot.so").absolutePath
    doLast {
        val code = ProcessBuilder(stripPath, "--strip-all", output)
            .inheritIO()
            .start()
            .waitFor()
        check(code == 0) { "llvm-strip failed with $code" }
    }
}

tasks.register<Copy>("prepareTimerRootJniLibs") {
    description = "prepareTimerRootJniLibs"
    dependsOn("buildTimerRootNative")
    from("build/native/libtimerroot.so")
    into("app/src/main/jniLibs/arm64-v8a")
    rename { "libtimerroot.so" }
    /* Strip only the packaged copy, mirroring prepareGhostlockJniLibs. */
    val stripPath = File(extractNdkTools().clang)
        .resolveSibling("llvm-strip").absolutePath
    val packagedPath = File(rootDir, "app/src/main/jniLibs/arm64-v8a/libtimerroot.so").absolutePath
    doLast {
        val code = ProcessBuilder(stripPath, "--strip-all", packagedPath)
            .inheritIO()
            .start()
            .waitFor()
        check(code == 0) { "llvm-strip failed with $code" }
    }
}

// Vendored CVE-2026-98937 probe (third_party/cve98937, woshigenm, MIT): the
// perf callchain permission-bypass KASLR leak as a standalone static PIE,
// packaged like the TimerRoot core so the debug screen can exec it (app user
// or shell via Shizuku).
tasks.register<Exec>("buildPerfProbeNative") {
    description = "Build the vendored CVE-2026-98937 probe (libperfprobe.so)"
    workingDir(rootProject.file("third_party/cve98937"))
    commandLine(
        "sh", "build.sh",
        rootProject.file("build/native/libperfprobe.so").absolutePath,
    )
    environment("CC", extractNdkTools().clang)
    environment("ANDROID_NDK_HOME", resolveNdkDir())
    inputs.files(
        fileTree("third_party/cve98937") { include("*.c", "*.h", "build.sh") },
    )
    outputs.file(file("build/native/libperfprobe.so"))
}

tasks.register<Copy>("preparePerfProbeJniLibs") {
    description = "preparePerfProbeJniLibs"
    dependsOn("buildPerfProbeNative")
    from("build/native/libperfprobe.so")
    into("app/src/main/jniLibs/arm64-v8a")
    rename { "libperfprobe.so" }
    val stripPath = File(extractNdkTools().clang)
        .resolveSibling("llvm-strip").absolutePath
    val packagedPath = File(rootDir, "app/src/main/jniLibs/arm64-v8a/libperfprobe.so").absolutePath
    doLast {
        val code = ProcessBuilder(stripPath, "--strip-all", packagedPath)
            .inheritIO()
            .start()
            .waitFor()
        check(code == 0) { "llvm-strip failed with $code" }
    }
}

// Vendored CVE-2026-98499 probe (third_party/cve98499, woshigenm, MIT): the
// wacom ToolSerial OOB-read leak (KASLR slide + uhid heap base) as a
// standalone static PIE; needs a writable /dev/uhid (usually the shell user).
tasks.register<Exec>("buildWacomProbeNative") {
    description = "Build the vendored CVE-2026-98499 probe (libwacomprobe.so)"
    workingDir(rootProject.file("third_party/cve98499"))
    commandLine(
        "sh", "build.sh",
        rootProject.file("build/native/libwacomprobe.so").absolutePath,
    )
    environment("CC", extractNdkTools().clang)
    environment("ANDROID_NDK_HOME", resolveNdkDir())
    inputs.files(
        fileTree("third_party/cve98499") { include("*.c", "*.h", "build.sh") },
    )
    outputs.file(file("build/native/libwacomprobe.so"))
}

tasks.register<Copy>("prepareWacomProbeJniLibs") {
    description = "prepareWacomProbeJniLibs"
    dependsOn("buildWacomProbeNative")
    from("build/native/libwacomprobe.so")
    into("app/src/main/jniLibs/arm64-v8a")
    rename { "libwacomprobe.so" }
    val stripPath = File(extractNdkTools().clang)
        .resolveSibling("llvm-strip").absolutePath
    val packagedPath = File(rootDir, "app/src/main/jniLibs/arm64-v8a/libwacomprobe.so").absolutePath
    doLast {
        val code = ProcessBuilder(stripPath, "--strip-all", packagedPath)
            .inheritIO()
            .start()
            .waitFor()
        check(code == 0) { "llvm-strip failed with $code" }
    }
}

// Vendored CVE-2026-99491 backend (third_party/wacomuaf, JANUS-KSU,
// ChaYeWuu, Apache-2.0): the wacom HID sibling-device UAF chain as a
// standalone static PIE, packaged like the TimerRoot core so the Shizuku
// runner execs it (shell domain: tracefs kprobe + writable /dev/uhid). The
// offsets are hardcoded for the prague/yili 6.12.69 build, so the app gates
// the run on the exact kernel release before launching it.
tasks.register<Exec>("buildWacomUafNative") {
    description = "Build the vendored CVE-2026-99491 backend (libwacomuaf.so)"
    workingDir(rootProject.file("third_party/wacomuaf"))
    commandLine(
        "sh", "build.sh",
        rootProject.file("build/native/libwacomuaf.so").absolutePath,
    )
    environment("CC", extractNdkTools().clang)
    environment("ANDROID_NDK_HOME", resolveNdkDir())
    inputs.files(
        fileTree("third_party/wacomuaf") { include("*.c", "*.inc", "build.sh") },
    )
    outputs.file(file("build/native/libwacomuaf.so"))
}

tasks.register<Copy>("prepareWacomUafJniLibs") {
    description = "prepareWacomUafJniLibs"
    dependsOn("buildWacomUafNative")
    from("build/native/libwacomuaf.so")
    into("app/src/main/jniLibs/arm64-v8a")
    rename { "libwacomuaf.so" }
    val stripPath = File(extractNdkTools().clang)
        .resolveSibling("llvm-strip").absolutePath
    val packagedPath = File(rootDir, "app/src/main/jniLibs/arm64-v8a/libwacomuaf.so").absolutePath
    doLast {
        val code = ProcessBuilder(stripPath, "--strip-all", packagedPath)
            .inheritIO()
            .start()
            .waitFor()
        check(code == 0) { "llvm-strip failed with $code" }
    }
}

// Vendored CVE-2026-64560 backend (third_party/prague64560, Prague-KSU,
// ChaYeWuu, Apache-2.0): the posix-cpu-timers non-leader exec() UAF chain
// as a standalone static PIE. The binary fingerprint-gates itself before
// any kernel write; the app adds a kernel-release whitelist on top. Its
// --preflight mode doubles as a safe debug-mode probe (no race, no writes).
tasks.register<Exec>("buildPrague64560Native") {
    description = "Build the vendored CVE-2026-64560 backend (libprague64560.so)"
    workingDir(rootProject.file("third_party/prague64560"))
    commandLine(
        "sh", "build.sh",
        rootProject.file("build/native/libprague64560.so").absolutePath,
    )
    environment("CC", extractNdkTools().clang)
    environment("ANDROID_NDK_HOME", resolveNdkDir())
    inputs.files(
        fileTree("third_party/prague64560") { include("*.c", "*.inc", "build.sh") },
    )
    outputs.file(file("build/native/libprague64560.so"))
}

tasks.register<Copy>("preparePrague64560JniLibs") {
    description = "preparePrague64560JniLibs"
    dependsOn("buildPrague64560Native")
    from("build/native/libprague64560.so")
    into("app/src/main/jniLibs/arm64-v8a")
    rename { "libprague64560.so" }
    val stripPath = File(extractNdkTools().clang)
        .resolveSibling("llvm-strip").absolutePath
    val packagedPath = File(rootDir, "app/src/main/jniLibs/arm64-v8a/libprague64560.so").absolutePath
    doLast {
        val code = ProcessBuilder(stripPath, "--strip-all", packagedPath)
            .inheritIO()
            .start()
            .waitFor()
        check(code == 0) { "llvm-strip failed with $code" }
    }
}
