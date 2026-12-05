package io.github.masgzy.ghostlock.vivo.domain.repository

import io.github.masgzy.ghostlock.vivo.data.ManagerScanner
import io.github.masgzy.ghostlock.vivo.domain.model.CpuPair
import io.github.masgzy.ghostlock.vivo.domain.model.DebugSettings
import io.github.masgzy.ghostlock.vivo.domain.model.KernelSnapshot
import io.github.masgzy.ghostlock.vivo.domain.model.OffsetCandidate
import io.github.masgzy.ghostlock.vivo.domain.model.OffsetImportResult
import io.github.masgzy.ghostlock.vivo.domain.model.ParseResult
import io.github.masgzy.ghostlock.vivo.domain.model.ProfileConfig
import io.github.masgzy.ghostlock.vivo.domain.model.ShizukuStatus
import io.github.masgzy.ghostlock.vivo.domain.model.TimerRootSymsSource
import io.github.masgzy.ghostlock.vivo.domain.model.UserProfileFile

interface GhostlockRepository {
    suspend fun snapshot(): KernelSnapshot

    fun selectCpuPair(index: Int)

    fun setSafeModeEnabled(enabled: Boolean)

    /** Skip the pre-attack KernelSU check and run the exploit as a test. */
    fun setForceAttackTest(enabled: Boolean)

    /** 关闭 vr.ko 绕过（非 vivo/iQOO 设备的兼容开关，见高级设置）。 */
    fun vrGuardDisabled(): Boolean

    fun setVrGuardDisabled(enabled: Boolean)

    /** 调试模式解锁状态（关于页版本号连击 5 次切换）。 */
    fun debugModeUnlocked(): Boolean

    fun setDebugModeUnlocked(unlocked: Boolean)

    /** 调试命令授权方式：true = Shizuku（shell uid 2000），false = 应用用户。 */
    fun debugShellAuthShizuku(): Boolean

    fun setDebugShellAuthShizuku(useShizuku: Boolean)

    /**
     * Runs one fixed debug probe command with the chosen authorization:
     * Shizuku (shell uid 2000) when [useShizuku] is set, otherwise the app's
     * own user. Returns the exit code, or null when the authorization path
     * is unavailable (Shizuku not running / not granted). Output streams via
     * [onLog].
     */
    suspend fun runDebugProbe(
        command: String,
        useShizuku: Boolean,
        onLog: (String) -> Unit,
    ): Int?

    /**
     * Runs one vendored PoC probe binary ([binary] = packaged jniLib name,
     * e.g. libperfprobe.so) with the chosen authorization. [args] carries an
     * optional single argument string (e.g. "--preflight" for the 64560
     * core's no-write preflight mode). The app-user path execs the extracted
     * lib directly; the Shizuku path stages it into the shell work dir
     * first. Returns the exit code, or null when the authorization path is
     * unavailable.
     */
    suspend fun runDebugBinaryProbe(
        binary: String,
        args: String?,
        useShizuku: Boolean,
        onLog: (String) -> Unit,
    ): Int?

    fun setShizukuEnabled(enabled: Boolean)

    /** Current Shizuku binder/permission state, for callers that need the
     * reason a probe path is unavailable (debug mode). */
    fun shizukuStatus(): ShizukuStatus

    /** User-chosen manager package, or null for auto-detect. */
    fun selectedManagerPackage(): String?

    fun setSelectedManagerPackage(pkg: String?)

    fun exploitChain(): io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain

    fun setExploitChain(chain: io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain)

    /** Explicit libksud.so choice inside the selected manager APK; null = auto. */
    fun ksudLibraryChoice(): String?

    fun setKsudLibraryChoice(entry: String?)

    /** The selected (or auto-resolved) manager's APK path, when installed. */
    suspend fun managerApkPath(): String?

    suspend fun listKsudLibraries(): List<io.github.masgzy.ghostlock.vivo.domain.model.KsudLibraryEntry>

    /** TimerRoot chain state: bundled/imported binary, staged ic-syms table. */
    suspend fun timerRootState(): io.github.masgzy.ghostlock.vivo.domain.model.TimerRootState

    /** Imports a user-provided t98260 binary (SAF uri). Returns the stored name. */
    suspend fun importTimerRootBinary(uri: String): String?

    /** Removes the imported t98260 binary; the run falls back to the bundled
     * libtimerroot.so. No-op when nothing was imported. */
    suspend fun removeTimerRootBinary()

    /**
     * Parses an ic-syms table (CVE-2026-98260) from a remote full-package
     * link, a local OTA zip / payload.bin document, or a cached boot image
     * with optional attached sidecar images. Local packages are read in
     * place (no full-package copy into app storage); boot / xbl_config /
     * uefi / vendor_boot are extracted from packages directly.
     */
    suspend fun parseTimerRootSyms(
        input: TimerRootSymsSource,
        onLog: (String) -> Unit = {},
    ): io.github.masgzy.ghostlock.vivo.domain.model.ParseResult

    /**
     * 固件预检 for the vendored CVE backends (99491/64560): extracts the
     * kernel release string from the same input universe as
     * [parseTimerRootSyms] — a remote full-package link, a local OTA zip /
     * payload.bin document, or a cached boot image with optional attached
     * sidecar images — without touching the live 98260 table. The vendored
     * cores hardcode their offsets, so this cannot feed them parsed values;
     * it answers one question before the user commits to a firmware:
     * does that image's kernel match the build the cores were built for?
     */
    suspend fun parseBackendFirmware(
        input: TimerRootSymsSource,
        onLog: (String) -> Unit = {},
    ): io.github.masgzy.ghostlock.vivo.domain.model.ParseResult

    /** Imports a ready-made ic-syms table (SAF uri). */
    suspend fun importTimerRootSyms(uri: String): String?

    /**
     * Copies one archived table (see TimerRootState.tables) over the live
     * `ic-syms.txt`: the explicit "指定加载" of the 98260 加载配置 page. Run,
     * edit and export all read the live table, so this is the equivalent of
     * loading a profile in the GhostLock chain. Returns false when the
     * archived table is missing or the copy failed.
     */
    suspend fun stageTimerRootTable(release: String): Boolean

    /**
     * Automatic table selection of the 98260 加载配置 page: stages the archive
     * whose kernel exactly matches [release] (normally the device's own). A
     * device kernel with no archive leaves the staged table untouched. Returns
     * the release that was staged, or null.
     */
    suspend fun autoMatchTimerRootTable(release: String?): String?

    /** Publishes the staged ic-syms table into Download/ and returns the
     * content uri (for sharing). Throws when no table is staged. */
    suspend fun publishTimerRootSyms(): String

    /** The staged ic-syms table text, or null when nothing is staged. */
    suspend fun readTimerRootSyms(): String?

    /**
     * Writes the edited ic-syms table back atomically (staged partial file +
     * rename). Returns false when no table was staged or the write failed.
     */
    suspend fun writeTimerRootSyms(text: String): Boolean

    /** IC_ALLOW_ANY_KERNEL for the TimerRoot chain (see TimerRootState). */
    fun timerRootAllowAnyKernel(): Boolean

    fun setTimerRootAllowAnyKernel(enabled: Boolean)

    /** Runs the TimerRoot (CVE-2026-98260) chain through Shizuku. */
    suspend fun runExploitAsTimerRoot(onLog: (String) -> Unit): Int

    /**
     * Vendored ChaYeWuu backend state (WACOM_UAF / PRAGUE_64560): packaged
     * core presence, the app-side kernel/device gate preview and the
     * imported KSU module payload. The authoritative gate re-runs
     * shell-side on every run.
     */
    suspend fun cveBackendState(chain: io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain): io.github.masgzy.ghostlock.vivo.domain.model.CveBackendState

    /** Imports a user-provided KSU module payload (.ko, SAF uri). */
    suspend fun importCvePayload(
        chain: io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain,
        uri: String,
    ): String?

    /** Removes the imported payload; the next run clears the shell side too. */
    suspend fun removeCvePayload(chain: io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain)

    /** Runs one vendored ChaYeWuu backend chain through Shizuku. */
    suspend fun runExploitAsCveBackend(
        chain: io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain,
        onLog: (String) -> Unit,
    ): Int

    /**
     * Absolute path of an already staged image (a `cacheDocument` target), or
     * null when nothing is staged under that name. The native runtime reads
     * the same directory through GHOSTLOCK_HOME, so the app can report the
     * state it will actually see.
     */
    fun stagedImagePath(fileName: String): String?

    /**
     * Copies a validated vendor_boot.img (magic-checked by the caller) to the
     * staged name the native runtime reads for the vivo/iQOO vr.ko probe.
     * Synchronous disk copy; call from Dispatchers.IO.
     */
    fun stageVendorBootImage(sourcePath: String)

    /** Launch the selected (or auto-resolved) root manager's main activity.
     * Returns the launched package, or null when nothing could be started. */
    fun launchRootManager(): String?

    /** Open the escalation success follow-up: launch the root manager when the
     * user enabled it. Default true. */
    fun launchManagerOnSuccess(): Boolean

    fun setLaunchManagerOnSuccess(enabled: Boolean)

    /** All installed non-system apps, compatible-first ordering. */
    suspend fun installedManagers(): List<ManagerScanner.Candidate>

    /**
     * Imports one or more picked documents (file name -> text). Includes are
     * resolved against the picked files first, then the bundled assets; a
     * missing include fails the import so the user can pick it too.
     */
    suspend fun importOffsets(documents: Map<String, String>): OffsetImportResult

    suspend fun confirmImport(documents: Map<String, String>): OffsetImportResult

    suspend fun parseSource(
        input: String,
        xblPath: String? = null,
        uefiPath: String? = null,
        /** vendor_boot.img (MediaTek only); derives kernel_phys_load AND
         * kernel_phys_offset from its header. */
        vendorBootPath: String? = null,
        overwrite: Boolean = false,
        onLog: (String) -> Unit = {},
    ): ParseResult

    suspend fun readDocument(uri: String): String

    suspend fun cacheDocument(uri: String, fileName: String): String

    suspend fun publishOffsets(candidate: OffsetCandidate): String

    /** Verbatim user-imported documents, newest first. */
    suspend fun userProfiles(): List<UserProfileFile>

    suspend fun deleteUserProfile(name: String): Boolean

    /** Returns the resulting file name, or null when the rename failed. */
    suspend fun renameUserProfile(name: String, newName: String): String?

    /** Renders a stored document as HOCON, writes it to Downloads and shares it. */
    suspend fun exportUserProfile(name: String): String

    /**
     * Converts a legacy stored document into the current layout, stores the
     * result as a new user document and returns its file name.
     */
    suspend fun convertUserProfile(name: String): String?

    /**
     * Opens an isolated editing session for the saved profile [name] (null for
     * the current builtin source) and returns its resolved configuration. The
     * session never touches the live attack controller until committed.
     */
    suspend fun beginEditSession(name: String?): ProfileConfig?

    /** Controller of the open editing session, null when none is open. */
    fun editSessionController(): ProfileConfigController?

    /** True when the session edits the profile the attack controller loads. */
    fun editSessionIsLive(): Boolean

    /** File name edited by the open session; null when it edits the builtin. */
    fun editSessionTarget(): String?

    /** Copies the session overrides into the live controller. */
    suspend fun commitEditSession(): Boolean

    /** Updates the edited document in place with the session result. */
    suspend fun saveEditSessionInPlace(): Boolean

    /** Stores the session result as a new saved profile; returns its name. */
    suspend fun saveEditSessionAsNew(): String?

    /** Renders the session result as HOCON, writes it to Downloads, shares it. */
    suspend fun exportEditSession(): String

    /** Release the editing session targets; a stored document uses its own. */
    fun editSessionRelease(): String?

    fun endEditSession()

    /** Single authority for loading, editing and exporting profile config. */
    fun profileController(): ProfileConfigController

    suspend fun debugSettings(): DebugSettings

    fun setDebugExportEnabled(enabled: Boolean)

    fun setDebugExportLocation(location: String)

    fun setDebugKernelLogEnabled(enabled: Boolean)

    suspend fun runExploit(pair: CpuPair, onLog: (String) -> Unit): Int

    suspend fun runExploitWithShizuku(pair: CpuPair, onLog: (String) -> Unit): Int

    /**
     * The step left `in_progress` by the previous run (usually a kernel panic),
     * or null when the last run completed/failed cleanly. `w3*` means Shizuku
     * (shell uid, no seccomp) can skip that stage.
     */
    suspend fun lastRunStuckStep(): String?

    fun requestShizukuPermission()

    fun setShizukuStatusListener(listener: (() -> Unit)?)

    fun close()
}
