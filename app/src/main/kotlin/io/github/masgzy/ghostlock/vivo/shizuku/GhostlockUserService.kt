package io.github.masgzy.ghostlock.vivo.shizuku

import android.content.Context
import android.os.Process
import androidx.annotation.Keep
import io.github.masgzy.ghostlock.vivo.data.ManagerScanner
import io.github.masgzy.ghostlock.vivo.data.NativeProfileDocument
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@Keep
class GhostlockUserService(private val context: Context) : IGhostlockUserService.Stub() {
    /* Thread that owns the current run, or null when the service is idle.
     * Owning is claimed from the runner thread itself, so a duplicate bind
     * (Shizuku can redeliver onServiceConnected) is refused while a run is
     * alive, whereas an owner whose thread has died is a leftover that must
     * not lock the chain out until the service restarts. */
    private val owner = AtomicReference<Thread?>()

    /** Runner-thread side: claims the service for this run. */
    private fun claimRun(onLog: (String) -> Unit, tag: String): Boolean {
        val me = Thread.currentThread()
        if (owner.compareAndSet(null, me)) return true
        val current = owner.get()
        if (current != null && current !== me && !current.isAlive) {
            onLog("$tag note: cleared a stale run flag (owner thread gone)")
            owner.set(null)
            return owner.compareAndSet(null, me)
        }
        return false
    }

    private fun releaseRun() {
        owner.compareAndSet(Thread.currentThread(), null)
    }

    private companion object {
        const val StatusMarker = "\u001eGLK_STATUS"
        const val StatusAck = "\u001eGLK_STATUS_ACK\n"
        const val StatusDisabled = "\u001eGLK_STATUS_DISABLED"
    }

    override fun runExploit(
        primaryCpu: Int,
        consumerCpu: Int,
        safeMode: Boolean,
        forceAttack: Boolean,
        profileBlob: ByteArray,
        debugDir: String?,
        postChain: String,
        callback: IGhostlockCallback,
        statusCallback: IGhostlockStatusCallback,
    ) = runExploitAsManager(
        primaryCpu, consumerCpu, safeMode, forceAttack, profileBlob, debugDir, null,
        postChain, callback, statusCallback,
    )

    override fun runExploitAsManager(
        primaryCpu: Int,
        consumerCpu: Int,
        safeMode: Boolean,
        forceAttack: Boolean,
        profileBlob: ByteArray,
        debugDir: String?,
        managerPackage: String?,
        postChain: String,
        callback: IGhostlockCallback,
        statusCallback: IGhostlockStatusCallback,
    ) {
        Thread({
            if (!claimRun(callback::onLog, "<s>")) {
                callback.onLog("<s> error: another GhostLock process is already running")
                callback.onComplete(1)
                return@Thread
            }
            val exitCode = runCatching {
                require(Process.myUid() == Process.SHELL_UID) {
                    "Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}"
                }
                val status = File("/proc/self/status").readText()
                require(Regex("(?m)^Seccomp:\\s*0$").containsMatchIn(status)) {
                    "Shizuku UserService is still seccomp-filtered"
                }
                val release = System.getProperty("os.version", "").orEmpty()
                require(profileBlob.size >= 16) { "profile blob is too short" }
                // PROFILE-SUGGEST-01: recommend_shizuku is a suggestion; the
                // blob's meta section carries it, and the app already chose the
                // Shizuku path, so it is logged, never a gate.
                if (NativeProfileDocument.fromBinary(profileBlob)?.recommendShizuku != 1u) {
                    callback.onLog("<s> kernel does not require Shizuku; running on user request")
                }

                val binary = File(context.applicationInfo.nativeLibraryDir, "libghostlock.so")
                require(binary.isFile) { "missing GhostLock binary: ${binary.absolutePath}" }

                val workDir = File("/data/local/tmp/ghostlock-app").apply {
                    require(isDirectory || mkdirs()) { "cannot create $absolutePath" }
                }
                callback.onLog("<s> Shizuku ready: uid=${Process.myUid()} Seccomp=0")
                callback.onLog("<s> kernel: $release")
                // Same resolution as the direct path: chosen manager first,
                // then the built-ins. Native gets the path via GHOSTLOCK_KSUD.
                val ksudPath = ManagerScanner.resolveDaemonBinary(context.packageManager, managerPackage)
                val isApatch = ManagerScanner.isApatch(ksudPath)
                val daemonTag = if (isApatch) "[apd]" else "[ksu]"
                if (ksudPath != null) {
                    callback.onLog("<s> ${if (isApatch) "apd" else "ksud"} resolved: ${ksudPath.absolutePath}")
                } else {
                    callback.onLog("<s> warning: ksud/apd not found")
                }
                val nativeLog = File(workDir, ".ghostlock_native.log").apply { writeText("") }
                // U01-S14: per-run KernelSU/APatch log so a previous run's markers can
                // never satisfy the handoff probe; the native process receives
                // the resolved path via GHOSTLOCK_KSU_LOG.
                val ksuLog = File(workDir, "ghostlock-ksu-${System.currentTimeMillis()}.log")
                // v2: safe_mode lives in the meta section; there is no fixed
                // slot offset, so the blob is rescanned and rewritten.
                val effectiveBlob = if (safeMode) {
                    NativeProfileDocument.patchSafeMode(profileBlob) ?: profileBlob
                } else {
                    profileBlob
                }
                val argv = mutableListOf(
                    binary.absolutePath,
                    "--ghostlock-app-call",
                    "--enable-status-record",
                )
                if (forceAttack) {
                    argv += "--force-attack"
                }
                if (!debugDir.isNullOrEmpty()) {
                    argv += listOf("--dump-kernel-log", debugDir)
                }
                callback.onLog("<b> starting native: ${binary.absolutePath}")
                ProcessBuilder(argv)
                    .directory(workDir)
                    .redirectErrorStream(true)
                    .redirectOutput(nativeLog)
                    .apply {
                        environment()["GHOSTLOCK_HOME"] = workDir.absolutePath
                        environment()["TMPDIR"] = workDir.absolutePath
                        environment()["HOME"] = workDir.absolutePath
                        environment()["GHOSTLOCK_KSU_LOG"] = ksuLog.absolutePath
                        if (ksudPath != null) {
                            environment()["GHOSTLOCK_KSUD"] = ksudPath.absolutePath
                        }
                        environment()["GHOSTLOCK_POST_CHAIN"] = postChain
                    }
                    .start()
                    .let { process ->
                        val stdinOut = process.outputStream
                        /* Length-prefixed GLK1; stdin stays open for the ACK. */
                        runCatching {
                            val length = effectiveBlob.size
                            stdinOut.write(
                                byteArrayOf(
                                    (length ushr 24).toByte(),
                                    (length ushr 16).toByte(),
                                    (length ushr 8).toByte(),
                                    length.toByte(),
                                ),
                            )
                            stdinOut.write(effectiveBlob)
                            stdinOut.flush()
                        }
                        // The native process writes its log to a file and this
                        // tailer forwards lines asynchronously. Reading a pipe
                        // here applied backpressure inside the PI race window
                        // (every line also costs a binder round trip), which
                        // stalled the route and ended in a kernel panic.
                        val tailer = Thread({
                            relayLog(nativeLog, ksuLog, daemonTag, callback, statusCallback, stdinOut)
                        }, "ghostlock-shizuku-tailer").apply {
                            isDaemon = true
                            start()
                        }
                        val exitCode = process.waitFor()
                        callback.onLog("<b> native exited code=$exitCode")
                        Thread.sleep(200)
                        tailer.interrupt()
                        tailer.join(1000)
                        exitCode
                    }
            }.getOrElse { error ->
                runCatching { callback.onLog("<s> error: ${error.message}") }
                1
            }
            releaseRun()
            runCatching { callback.onComplete(exitCode) }
        }, "ghostlock-shizuku-runner").start()
    }

    /** Forward complete native log lines without ever blocking the native
     * process; the file is the transport, binder is only the display path. */
    /** Forwards status events to the app (persist) and ACKs the native process;
     *  returns true when the line was a status event. */
    private fun handleStatusLine(
        line: String,
        statusCallback: IGhostlockStatusCallback,
        stdinOut: java.io.OutputStream,
    ): Boolean {
        if (!line.startsWith(StatusMarker)) return false
        if (line.contains(StatusDisabled)) {
            runCatching { statusCallback.onStatus("", "disabled") }
            return true
        }
        val parts = line.removePrefix(StatusMarker).trim().split(' ')
        if (parts.size >= 2) {
            runCatching { statusCallback.onStatus(parts[0], parts[1]) }
            runCatching {
                stdinOut.write(StatusAck.toByteArray(Charsets.UTF_8))
                stdinOut.flush()
            }
        }
        return true
    }

    private fun drainCompleteLines(
        file: File,
        offset: Long,
        pending: StringBuilder,
        onLine: (String) -> Unit,
    ): Long {
        if (!file.isFile) return offset
        var cur = offset
        RandomAccessFile(file, "r").use { handle ->
            if (cur > handle.length()) {
                cur = 0
                pending.clear()
            }
            handle.seek(cur)
            while (true) {
                val byte = handle.read()
                if (byte == -1) break
                if (byte == '\n'.code) {
                    val line = pending.toString()
                    pending.clear()
                    cur = handle.filePointer
                    if (line.isNotEmpty()) onLine(line)
                } else {
                    pending.append(byte.toChar())
                }
            }
        }
        return cur
    }

    private fun relayLog(
        logFile: File,
        ksuLogFile: File,
        daemonTag: String,
        callback: IGhostlockCallback,
        statusCallback: IGhostlockStatusCallback,
        stdinOut: java.io.OutputStream,
    ) {
        var offset = 0L
        val pending = StringBuilder()
        var ksuOffset = 0L
        val ksuPending = StringBuilder()
        while (!Thread.currentThread().isInterrupted) {
            try {
                offset = drainCompleteLines(logFile, offset, pending) { line ->
                    if (!handleStatusLine(line, statusCallback, stdinOut)) {
                        runCatching { callback.onLog(line) }
                    }
                }
                ksuOffset = drainCompleteLines(ksuLogFile, ksuOffset, ksuPending) { line ->
                    runCatching { callback.onLog("$daemonTag $line") }
                }
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            } catch (_: Exception) {
                try {
                    Thread.sleep(200)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            }
        }
    }

    /**
     * Debug-mode probe: runs one fixed command with `sh -c` as the shell user
     * and streams the merged stdout/stderr through the callback. Not gated by
     * claimRun — probes are read-only diagnostics that must work even while
     * an exploit owns the single-run slot.
     */
    override fun runProbe(command: String, callback: IGhostlockCallback) {
        Thread({
            var exitCode = -1
            try {
                val process = ProcessBuilder("sh", "-c", command)
                    .redirectErrorStream(true)
                    .start()
                process.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach(callback::onLog)
                }
                exitCode = process.waitFor()
            } catch (error: Exception) {
                callback.onLog("probe error: ${error.message}")
            } finally {
                callback.onComplete(exitCode)
            }
        }, "ghostlock-probe").start()
    }

    /**
     * Debug-mode probe execution of a vendored PoC binary: the apk lib dir is
     * world-readable but its SELinux label is not meant for direct shell exec,
     * so the file is staged into the shell work dir (copy + exec bit) first —
     * the same placement the TimerRoot staging uses.
     */
    override fun runProbeBinary(path: String, args: String?, callback: IGhostlockCallback) {
        Thread({
            var exitCode = -1
            var staged: File? = null
            try {
                val work = timerRootWorkDir()
                val target = File(work, File(path).name)
                staged = target
                FileInputStream(path).use { input ->
                    FileOutputStream(target).use { output -> input.copyTo(output) }
                }
                target.setReadable(true, false)
                target.setExecutable(true, false)
                val command = buildList {
                    add(target.absolutePath)
                    if (!args.isNullOrBlank()) addAll(args.trim().split(' '))
                }
                val process = ProcessBuilder(command)
                    .redirectErrorStream(true)
                    .start()
                process.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach(callback::onLog)
                }
                exitCode = process.waitFor()
            } catch (error: Exception) {
                callback.onLog("probe error: ${error.message}")
            } finally {
                staged?.delete()
                callback.onComplete(exitCode)
            }
        }, "ghostlock-probe-bin").start()
    }

    override fun destroy() {
        if (owner.get() == null) kotlin.system.exitProcess(0)
    }

    /* ---- TimerRoot (CVE-2026-98260) chain ------------------------------
     *
     * Contract reverse-engineered from the reference front-end
     * (com.ksu.cve98260 2.3.8, xxTurborocketxx/TimerRoot lineage): the
     * t98260 binary runs in the shell domain (it needs tracefs), escalates
     * on its own, then hands root to KernelSU via the ksud late-load. All
     * artifacts live in this service's workDir so the shell side never has
     * to read the app's 0700 data dir (the reference app points IC_HOME at
     * its filesDir and relies on root having been reached by then; keeping
     * everything under /data/local/tmp avoids that ordering entirely).
     */

    private fun timerRootWorkDir(): File =
        File("/data/local/tmp/ghostlock-app").apply { mkdirs() }

    /** Chunked upload of a user-provided t98260 binary (binder caps a
     * single transaction at ~1 MB; the exploit is ~2.4 MB). */
    override fun pushTimerRootBinary(chunk: ByteArray, offset: Int, total: Int) {
        try {
            val work = timerRootWorkDir()
            val staged = File(work, "t98260-user")
            if (offset == 0) staged.delete()
            require(offset == staged.length().toInt()) {
                "push out of order: have ${staged.length()}, got offset $offset"
            }
            require(offset + chunk.size <= total) { "push exceeds declared total $total" }
            FileOutputStream(staged, true).use { it.write(chunk) }
            if (staged.length().toInt() == total) {
                staged.setExecutable(true, false)
                staged.setReadable(true, false)
            }
        } catch (_: Exception) {
            /* The next run's preflight reports the mismatch; the push API
             * stays fire-and-forget like the rest of the Shizuku surface. */
        }
    }

    /**
     * Drops the shell-side imported binary. The pushed t98260-user used to
     * outlive the app-side import it came from (removeTimerRootBinary only
     * deletes filesDir/t98260.bin), and since staging prefers it over the
     * bundled library, a long-removed import kept silently winning every
     * run while the config screen said "bundled". The staged t98260 of the
     * last run goes too; the next run re-stages from whatever is current.
     */
    override fun clearTimerRootBinary() {
        runCatching {
            val work = timerRootWorkDir()
            File(work, "t98260-user").delete()
            /* The staged t98260 is re-copied on every run, so dropping it is
             * hygiene only. While a run owns the service it may be the binary
             * that runner is about to exec (a duplicate bind used to delete it
             * here and the exec failed with ENOENT); leave it alone then. */
            if (owner.get() == null) File(work, "t98260").delete()
        }
    }

    override fun runTimerRoot(
        managerApk: String?,
        ksudEntry: String?,
        managerPackage: String?,
        symsTable: String?,
        safeMode: Boolean,
        allowAnyKernel: Boolean,
        postChain: String,
        exploitPath: String,
        callback: IGhostlockCallback,
    ) {
        Thread({
            if (!claimRun(callback::onLog, "<t>")) {
                callback.onLog("<t> error: another GhostLock process is already running")
                callback.onComplete(1)
                return@Thread
            }
            val exitCode = runCatching {
                require(Process.myUid() == Process.SHELL_UID) {
                    "Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}"
                }
                val release = System.getProperty("os.version", "").orEmpty()
                callback.onLog("<t> TimerRoot chain: kernel=$release")
                val work = timerRootWorkDir()
                val exploit = stageTimerRootBinary(work, callback)

                // ksud: an explicit library choice wins; otherwise the same
                // resolution order as the GhostLock chain (chosen manager,
                // built-ins, content probe for name-randomized managers).
                val ksud = stageKsud(work, managerApk, ksudEntry, managerPackage, callback)
                val daemonIsApatch = ksud?.let { ManagerScanner.isApatch(it) } ?: false
                val managerPkg = resolveManagerPackage(managerPackage)

                // ic-syms table for builds outside the binary's built-ins.
                var symsFile: File? = null
                if (!symsTable.isNullOrEmpty()) {
                    symsFile = File(work, "ic-syms.txt")
                    symsFile.writeText(symsTable)
                    callback.onLog("<t> ic-syms table staged (${symsTable.length} bytes)")
                }

                /* 后利用链选项只剩完整/仅 permissive；script 模式已按用户决策
                 * 移除（功能收敛）。 */
                val handoff = File(work, "ghostlock-ksu.sh")
                handoff.writeText(
                    ksuHandoffScript(work.absolutePath, safeMode, managerPkg, daemonIsApatch),
                )
                handoff.setExecutable(true, false)

                /* Preflight: a vendored core answers `t98260 info` with an
                 * [info] banner before anything touches the kernel. An
                 * imported binary that stays silent here is not a
                 * compatible build (upstream release, stale artifact,
                 * renamed file): running it used to exit 0 within
                 * milliseconds having done nothing, which the app then
                 * misreported as "chain completed". */
                preflightTimerRoot(work, exploit, symsFile, allowAnyKernel, callback)

                val log = File(work, "ic.log")
                log.delete()
                /* ksu-load.log only gets appended to by the root child's handoff
                 * script; without this delete every run relayed every earlier
                 * run's rounds too (a failed physrw attempt read like a
                 * successful ksu handoff). One run, one log. */
                File(work, "ksu-load.log").delete()
                val env = buildMap<String, String> {
                    put("IC_HOME", work.absolutePath)
                    put("T28_NO_HOLD", "1")
                    put("IC_PLANT_ATTEMPTS", "32")
                    put("IC_DISCOVER_ATTEMPTS", "16")
                    put("IC_DISCOVER_WAIT_MS", "1000")
                    put("IC_EXEC_PAYLOAD", "1")
                    /* The ksu-mode root child execs PAYLOAD_CMD via
                     * /system/bin/sh -c once the fake cred lands
                     * (timer98260.c wait_child_main). Without this variable
                     * it falls back to the hardcoded
                     * /data/local/tmp/ksu_stage.sh, which nothing writes:
                     * the escalation could succeed while nothing was ever
                     * installed. */
                    put("PAYLOAD_CMD", "sh '${handoff.absolutePath}'")
                    put("HOME", work.absolutePath)
                    put("TMPDIR", work.absolutePath)
                    /* 后利用链「仅 permissive」(IC_POST_CHAIN=permissive): the
                     * core stops right after the SELinux stage and the vr
                     * de-tag -- no cred endgame, no ksud handoff, nothing
                     * installed (same semantics as the GhostLock chain's
                     * permissive-only). */
                    if (postChain.trim() == "permissive") {
                        put("IC_POST_CHAIN", "permissive")
                    }
                    symsFile?.let { put("IC_SYMS_FILE", it.absolutePath) }
                    ksud?.let { put("IC_KSUD", it.absolutePath) }
                    /* The core waits for kernelsu in /proc/modules itself and
                     * then leaves the manager launch to the app (which knows
                     * the installed manager), instead of am-starting the
                     * hardcoded me.weishu.kernelsu activity and failing the
                     * handoff on a SukiSU Nova / APatch device. */
                    put("IC_KSU_NO_LAUNCH", "1")
                    managerPkg?.let { put("IC_KSU_PKG", it) }
                    /* IC_ALLOW_ANY_KERNEL: run an imported t98260 whose built-in
                     * profile targets a different kernel. The staged ic-syms
                     * table supplies this boot's slide, so the writes stay
                     * aimed; without a table this is a blind override and the
                     * log says so. */
                    if (allowAnyKernel) {
                        put("IC_ALLOW_ANY_KERNEL", "1")
                        callback.onLog(
                            "<t> IC_ALLOW_ANY_KERNEL=1: profile gate bypassed" +
                                if (symsFile != null) " (slide from the staged ic-syms table)"
                                else " (WARNING: no ic-syms table staged, the slide is guessed)",
                        )
                    }
                }
                /* 利用路径 (utilization path): "physrw" swaps the fake-cred
                 * plant for a pipe physical-read/write window (in-place cred
                 * patch); everything else stays the ksu endgame. An unknown
                 * value keeps the historical fake-cred path. The post-chain
                 * stays the ksu handoff for "full"; "permissive" stops the
                 * core right after the SELinux stage + vr de-tag. */
                val t98260Mode = if (exploitPath.trim() == "pipe-physrw") "physrw" else "ksu"
                callback.onLog("<t> launching t98260 ($t98260Mode mode; post-chain=$postChain)")
                val process = ProcessBuilder(
                    listOf(exploit.absolutePath, t98260Mode),
                )
                    .directory(work)
                    .redirectErrorStream(true)
                    .redirectOutput(log)
                    .apply { environment().putAll(env) }
                    .start()
                val relayState = RelayState()
                val tailer = Thread({
                    relayFile(log, relayState, callback)
                }, "timerroot-tailer").apply { isDaemon = true; start() }
                val code = process.waitFor()
                /* Stop the polling tailer, then drain what it may not have
                 * relayed yet from its own offset, and surface the handoff
                 * log the root child wrote — the ksu installation is part of
                 * the chain result and used to be completely invisible. */
                tailer.interrupt()
                tailer.join(1000)
                relayNewLines(log, relayState, callback)
                relayHandoffLog(work, callback)
                callback.onLog("<t> t98260 exited code=$code")
                code
            }.getOrElse { error ->
                runCatching { callback.onLog("<t> error: ${error.message}") }
                1
            }
            releaseRun()
            runCatching { callback.onComplete(exitCode) }
        }, "timerroot-runner").start()
    }

    /** Staging precedence, mirrored by timerRootState(): the user-pushed
     * (imported) binary wins — an explicit choice — then the CI-built
     * generic libtimerroot.so from the APK's jniLibs, then the legacy
     * assets/t98260 dev asset.
     *
     * The copy lands on a temp name and is renamed over `t98260`, so the
     * target never passes through a not-there state while another reader
     * (a duplicate bind's reconcile step, the previous run's exit) looks at
     * it. */
    private fun stageTimerRootBinary(work: File, callback: IGhostlockCallback): File {
        val target = File(work, "t98260")
        val pushed = File(work, "t98260-user")
        if (pushed.isFile && pushed.length() > 0) {
            installExecutable(pushed, target)
            callback.onLog("<t> t98260: user-provided (${pushed.length()} bytes)")
            return target
        }
        val library = File(context.applicationInfo.nativeLibraryDir, "libtimerroot.so")
        if (library.isFile && library.length() > 0) {
            installExecutable(library, target)
            callback.onLog(
                "<t> t98260: bundled libtimerroot.so (${library.length()} bytes, " +
                    "config-driven; kernel profile from the staged table)",
            )
            return target
        }
        val fromAsset = runCatching {
            val staged = File(work, "t98260.staged")
            context.assets.open("t98260").use { input ->
                FileOutputStream(staged).use { output -> input.copyTo(output) }
            }
            installExecutable(staged, target)
            true
        }.getOrDefault(false)
        if (fromAsset && target.length() > 0) {
            callback.onLog("<t> t98260: embedded asset (${target.length()} bytes)")
            return target
        }
        error(
            "t98260 binary is missing: the APK bundles no libtimerroot.so, " +
                "carries no assets/t98260 and no user binary was imported. " +
                "Import one in the TimerRoot config screen first.",
        )
    }

    /** Copies [source] next to [target] and renames it into place with the
     * executable bit set; a leftover temp is removed. */
    private fun installExecutable(source: File, target: File) {
        val temp = File(target.parentFile, target.name + ".staged")
        temp.delete()
        source.copyTo(temp, overwrite = true)
        temp.setExecutable(true, false)
        if (!temp.renameTo(target)) {
            // Same-filesystem rename only fails on an exotic mount; fall back
            // to a plain copy so the run still has a binary.
            temp.copyTo(target, overwrite = true)
            target.setExecutable(true, false)
            temp.delete()
        }
    }

    /** Package name of the manager the handoff should name for ksud: the
     * chosen package when the app picked one and it is installed, else the
     * first installed candidate from the usual resolution order. Null when
     * nothing is found. */
    private fun resolveManagerPackage(chosen: String?): String? {
        val pm = context.packageManager
        if (!chosen.isNullOrEmpty() && runCatching { pm.getApplicationInfo(chosen, 0) }.isSuccess) {
            return chosen
        }
        return ManagerScanner.resolvePackages(null).firstOrNull { pkg ->
            runCatching { pm.getApplicationInfo(pkg, 0) }.isSuccess
        }
    }

    /** Extracts the chosen .so from the manager APK, or resolves the usual way. */
    private fun stageKsud(
        work: File,
        managerApk: String?,
        ksudEntry: String?,
        managerPackage: String?,
        callback: IGhostlockCallback,
    ): File? {
        val target = File("/data/local/tmp/ksud")
        if (!managerApk.isNullOrEmpty() && !ksudEntry.isNullOrEmpty()) {
            val code = ProcessBuilder(
                "sh", "-c",
                "unzip -p '$managerApk' '$ksudEntry' > '${target.absolutePath}' && " +
                    "chmod 755 '${target.absolutePath}'",
            ).redirectErrorStream(true).start().waitFor()
            if (code == 0 && target.isFile && target.length() > 0) {
                callback.onLog("<t> ksud: $ksudEntry extracted from manager APK")
                return target
            }
            callback.onLog("<t> warning: chosen ksud entry extract failed; falling back to auto resolution")
        }
        /* Same resolution as the GhostLock chain: chosen package first, then
         * the built-ins, libksud.so / libapd.so by name and the content probe
         * for the name-randomized managers (SukiSU Nova). Without this the
         * TimerRoot handoff silently missed APatch/FolkPatch managers. */
        val resolved = ManagerScanner.resolveDaemonBinary(context.packageManager, managerPackage)
            ?: return null
        resolved.copyTo(target, overwrite = true)
        target.setExecutable(true, false)
        val tag = if (ManagerScanner.isApatch(resolved)) "apd" else "ksud"
        callback.onLog("<t> $tag resolved: ${resolved.absolutePath}")
        return target
    }

    /** Forwards a growing log file to the app without blocking the exploit. */
    private fun relayFile(
        logFile: File,
        state: RelayState,
        callback: IGhostlockCallback,
    ) {
        while (!Thread.currentThread().isInterrupted) {
            try {
                relayNewLines(logFile, state, callback)
                Thread.sleep(150)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            } catch (_: Exception) {
                try {
                    Thread.sleep(200)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            }
        }
    }

    /** Incremental read state shared by the tailer thread and the final
     * synchronous drain after the process exits. */
    private class RelayState {
        var offset = 0L
        val pending = StringBuilder()
    }

    /** Reads the bytes of [file] past [state]'s offset and relays every
     * complete line (t98260 prints unbuffered, newline-terminated). */
    private fun relayNewLines(
        file: File,
        state: RelayState,
        callback: IGhostlockCallback,
    ) {
        if (!file.isFile) return
        try {
            RandomAccessFile(file, "r").use { handle ->
                if (state.offset > handle.length()) {
                    state.offset = 0
                    state.pending.clear()
                }
                handle.seek(state.offset)
                while (true) {
                    val byte = handle.read()
                    if (byte == -1) break
                    if (byte == '\n'.code) {
                        val line = state.pending.toString()
                        state.pending.clear()
                        state.offset = handle.filePointer
                        if (line.isNotEmpty()) {
                            /* Raw, no <k>/<t> wrapper: t98260 lines carry their
                             * own [+]/[*]/[!]/[t] markers, which FormatLogUseCase
                             * colors exactly like the GhostLock native log — the
                             * TimerRoot chain used to render as a wall of uniform
                             * teal with zero progress visibility. */
                            runCatching { callback.onLog(line) }
                        }
                    } else {
                        state.pending.append(byte.toChar())
                    }
                }
            }
        } catch (_: Exception) {
            /* The tailer retries on the next poll; the final drain simply
             * misses a line, which the log file keeps for the next run. */
        }
    }

    /**
     * Relays the handoff script's log after the run. The root child writes
     * it from the PAYLOAD_CMD script (ksud install, late-load, daemon); it
     * is the only record of what the KernelSU handoff actually did.
     */
    private fun relayHandoffLog(work: File, callback: IGhostlockCallback) {
        val handoffLog = File(work, "ksu-load.log")
        if (!handoffLog.isFile) return
        runCatching {
            handoffLog.readLines().filter { it.isNotBlank() }.forEach { line ->
                /* Raw relay: the script's own [+]/[*]/[!] markers drive the
                 * log coloring, same as the GhostLock ksu log. */
                runCatching { callback.onLog(line) }
            }
        }
    }

    /**
     * `t98260 info` preflight (see timer98260.c: runs before the kernel gate,
     * no side effects beyond reads). The vendored core answers with an
     * `[info] build=... geom=n/16 tblbuild=...` banner; the relay makes the
     * table/kernel match visible to the user before anything runs.
     */
    private fun preflightTimerRoot(
        work: File,
        exploit: File,
        symsFile: File?,
        allowAnyKernel: Boolean,
        callback: IGhostlockCallback,
    ) {
        val infoLog = File(work, "ic-info.log")
        infoLog.delete()
        val process = ProcessBuilder(listOf(exploit.absolutePath, "info"))
            .directory(work)
            .redirectErrorStream(true)
            .redirectOutput(infoLog)
            .apply {
                environment().apply {
                    symsFile?.let { put("IC_SYMS_FILE", it.absolutePath) }
                    if (allowAnyKernel) put("IC_ALLOW_ANY_KERNEL", "1")
                }
            }
            .start()
        /* A vendored core answers within a few hundred milliseconds
         * (kallsyms read plus table load); a foreign binary may instead
         * start an exploit attempt, so the preflight is capped and the
         * process killed. */
        if (!process.waitFor(3, TimeUnit.SECONDS)) {
            process.destroyForcibly()
        }
        val lines = runCatching { infoLog.readLines() }.getOrDefault(emptyList())
        lines.filter { it.isNotBlank() }.take(30).forEach { line ->
            /* Raw relay so the [info]/[geo] banner lines color themselves. */
            runCatching { callback.onLog(line) }
        }
        val banner = lines.firstOrNull { it.contains("[info] build=") }
        if (banner == null) {
            error(
                "t98260 info preflight failed: the staged binary produced no " +
                    "[info] banner — it is not a compatible t98260 core build " +
                    "(imported upstream release or stale artifact). Import a " +
                    "build of this repository's third_party/timerroot, or use " +
                    "the bundled libtimerroot.so."
            )
        }
        /* A short geometry warning now beats a refused table-driven run
         * later: the kernel gate needs all 16 essential keys. */
        Regex("geom=(\\d+)/").find(banner)?.groupValues?.get(1)?.toIntOrNull()
            ?.let { essential ->
                if (essential < 16) {
                    callback.onLog(
                        "<t> warning: staged table geometry incomplete " +
                            "($essential/16) — re-parse this kernel's boot image"
                    )
                }
            }
    }

    /**
     * The KernelSU handoff the root child executes after the escalation
     * (IC_EXEC_PAYLOAD=1, PAYLOAD_CMD). Mirrors the reference front-end's
     * script: install ksud to /data/adb/ksud, late-load the kernelsu module
     * for this KMI (naming the manager package, which SukiSU Nova and the
     * other forks accept) -- late-load daemonises on its own. The log is
     * ksu-load.log, which [relayHandoffLog] relays after the run. HOME_DIR is
     * this service's workDir. APatch has no late-load: its daemon is only
     * reported, and the core's module wait then ends the run as failed
     * rather than pretending.
     */
    /**
     * Root-side KSU handoff, shared by the TimerRoot chain (PAYLOAD_CMD)
     * and the CVE backends (KSU_LATELOAD_CMD vendored hook): installs the
     * staged daemon to /data/adb/ksud and runs `ksud late-load` for the
     * current KMI — the daemon binary embeds the kernelsu module paired
     * with its build, so no user-imported .ko is needed.
     */
    private fun ksuHandoffScript(
        homeDir: String,
        safeMode: Boolean,
        managerPackage: String?,
        daemonIsApatch: Boolean,
    ): String {
        val pkg = managerPackage ?: "me.weishu.kernelsu"
        return buildString {
            append("#!/system/bin/sh\n")
            append("HOME_DIR='").append(homeDir).append("'\n")
            append("LOG=\"\$HOME_DIR/ksu-load.log\"\n")
            append("KSUD=\"\$HOME_DIR/ksud\"\n")
            append("[ -x \"\$KSUD\" ] || KSUD=/data/local/tmp/ksud\n")
            append("[ -x \"\$KSUD\" ] || KSUD=/data/adb/ksud\n")
            append("echo \"[*] uid=\$(id -u) ksud=\$KSUD pkg=$pkg\" >>\"\$LOG\"\n")
            append("chmod 644 \"\$LOG\" 2>/dev/null\n")
            append("if [ -x \"\$KSUD\" ] && [ \"\$KSUD\" != /data/adb/ksud ]; then\n")
            append("  mkdir -p /data/adb 2>/dev/null\n")
            append("  cp -f \"\$KSUD\" /data/adb/ksud 2>/dev/null && chmod 755 /data/adb/ksud 2>/dev/null && \\\n")
            append("    echo \"[+] ksud installed -> /data/adb/ksud\" >>\"\$LOG\"\n")
            append("fi\n")
            append("echo 0 > /sys/fs/selinux/checkreqprot 2>/dev/null\n")
            append("KVER=\$(uname -r | cut -d. -f1-2)\n")
            append("AVER=\$(uname -r | grep -o 'android[0-9]*' | head -1)\n")
            append("KMI=\"\$AVER-\$KVER\"\n")
            if (safeMode) {
                append("echo \"[*] safe mode: disabling modules\" >>\"\$LOG\"\n")
                append("for m in /data/adb/modules/*/; do touch \"\$m/disable\" 2>/dev/null; done\n")
            }
            if (daemonIsApatch) {
                append("echo '[!] apd (APatch) has no late-load; the 98260 ksu endgame needs a " +
                    "KernelSU-family manager' >>\"\$LOG\"\n")
                append("exit 1\n")
            }
            append("[ -x \"\$KSUD\" ] || { echo '[!] ksud missing' >>\"\$LOG\"; exit 1; }\n")
            append("if pgrep -f ksud >/dev/null 2>&1; then\n")
            append("  echo '[+] ksud daemon already running' >>\"\$LOG\"\n")
            append("else\n")
            append("  if grep -q '^kernelsu[[:space:]]' /proc/modules 2>/dev/null; then\n")
            append("    echo '[*] kernelsu already resident; late-load will skip the ko and still register' >>\"\$LOG\"\n")
            append("  fi\n")
            append("  echo \"[*] late-load kmi=\$KMI allow-shell package=$pkg\" >>\"\$LOG\"\n")
            /* --allow-shell / --package-name are SukiSU ksud flags that the
             * KernelSU forks accept; the exit code is captured before the
             * output file is appended so it is the real late-load status. */
            append("  \"\$KSUD\" late-load --kmi \"\$KMI\" --allow-shell --package-name '$pkg' " +
                ">\"\$HOME_DIR/late-load.out\" 2>&1\n")
            append("  RC=\$?\n")
            /* Official KernelSU ksud may not know the SukiSU-only flags (upstream
             * dropped --allow-shell for that reason); whenever the flagged
             * form fails, retry with the plain KMI form -- a second late-load
             * is harmless if the module is already resident. */
            append("  if [ \$RC -ne 0 ] && grep -q '^kernelsu[[:space:]]' /proc/modules 2>/dev/null; then\n")
            append("    echo '[*] module already resident; keeping the flagged late-load result' >>\"\$LOG\"\n")
            append("  elif [ \$RC -ne 0 ]; then\n")
            append("    echo '[*] retrying late-load without the SukiSU-only flags' >>\"\$LOG\"\n")
            append("    \"\$KSUD\" late-load --kmi \"\$KMI\" >\"\$HOME_DIR/late-load.out\" 2>&1; RC=\$?\n")
            append("  fi\n")
            append("  cat \"\$HOME_DIR/late-load.out\" >>\"\$LOG\"\n")
            append("  echo \"[*] late-load exit=\$RC\" >>\"\$LOG\"\n")
            /* No manual daemon start: ksud has no --daemon flag and no daemon
             * subcommand (clap rejects it on every fork measured -- SukiSU and
             * the official cli both). late-load daemonises on its own, and when
             * the module is already resident it skips the insmod while still
             * re-registering the manager package and restarting the daemon
             * (late_load.rs), so a daemon that died since an earlier successful
             * run this boot is recovered by simply re-running late-load. */
            append("  i=0\n")
            append("  while [ \$i -lt 30 ] && ! pgrep -f ksud >/dev/null 2>&1; do\n")
            append("    i=\$((i+1)); sleep 0.1\n")
            append("  done\n")
            append("fi\n")
            append("pgrep -f ksud >/dev/null 2>&1 && echo \"[+] ksud daemon running\" >>\"\$LOG\" || \\\n")
            append("  echo '[!] ksud daemon not running' >>\"\$LOG\"\n")
            /* The module line shows up ~100 ms AFTER late-load returns and the
             * daemon is up (the load itself is asynchronous on SukiSU Nova):
             * a single immediate grep reported 'not resident' on every
             * otherwise-successful run, contradicting the engine's own
             * verified gate later in the same log.  Poll for up to 5 s before
             * publishing a verdict; the engine's 60 s gate still catches a
             * real load failure. */
            append("MI=0\n")
            append("while [ \$MI -lt 50 ] && ! grep -q '^kernelsu[[:space:]]' /proc/modules 2>/dev/null; do MI=\$((MI+1)); sleep 0.1; done\n")
            append("grep -q '^kernelsu[[:space:]]' /proc/modules 2>/dev/null && \\\n")
            append("  echo \"[+] KernelSU module resident (after \${MI}00 ms)\" >>\"\$LOG\" || \\\n")
            append("  echo '[!] kernelsu module not resident after 5 s (late-load is asynchronous; the engine gate will confirm)' >>\"\$LOG\"\n")
            /* Cold-start the manager for the app's launch: a manager process
             * left over from before the escalation (the user had it open to
             * check things) crashes when the launch intent resumes it against
             * a half-initialized KernelSU — reported as "the auto-launched
             * manager crashes, reopening manually works". Root can always
             * force-stop; when nothing was running this is a no-op. */
            append("am force-stop '$pkg' 2>/dev/null\n")
            append("echo \"[*] manager $pkg force-stopped for a cold start\" >>\"\$LOG\"\n")
        }
    }
}
