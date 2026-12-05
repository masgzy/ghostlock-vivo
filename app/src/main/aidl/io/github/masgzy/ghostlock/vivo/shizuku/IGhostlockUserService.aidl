package io.github.masgzy.ghostlock.vivo.shizuku;

import io.github.masgzy.ghostlock.vivo.shizuku.IGhostlockCallback;
import io.github.masgzy.ghostlock.vivo.shizuku.IGhostlockStatusCallback;

interface IGhostlockUserService {
    void destroy() = 16777114;
    void runExploit(int primaryCpu, int consumerCpu, boolean safeMode, boolean forceAttack, in byte[] profileBlob, @nullable String debugDir, IGhostlockCallback callback, IGhostlockStatusCallback statusCallback) = 2;
    void runExploitAsManager(int primaryCpu, int consumerCpu, boolean safeMode, boolean forceAttack, in byte[] profileBlob, @nullable String debugDir, @nullable String managerPackage, IGhostlockCallback callback, IGhostlockStatusCallback statusCallback) = 3;
    /* managerPackage: the app's chosen root manager, so the shell-side auto
     * resolution starts from the same package the user picked instead of the
     * built-in order. */
    void runTimerRoot(@nullable String managerApk, @nullable String ksudEntry, @nullable String managerPackage, @nullable String symsTable, boolean safeMode, boolean allowAnyKernel, IGhostlockCallback callback) = 4;
    void pushTimerRootBinary(in byte[] chunk, int offset, int total) = 5;
    /* Drops the shell-side copy of an imported t98260 (t98260-user plus the
     * staged t98260 of the last run). Called when the app-side import is
     * removed and as a reconcile step before every run without an import —
     * the shell-side file outlives the app-side one and used to win the
     * staging precedence forever. */
    void clearTimerRootBinary() = 6;
    /* Debug-mode probe execution: runs one fixed command as shell (uid 2000)
     * and streams its stdout/stderr through the callback. Exit code arrives
     * via onComplete. */
    void runProbe(String command, IGhostlockCallback callback) = 7;
    /* Debug-mode probe execution of a vendored PoC binary: stages the file
     * (world-readable apk lib) into the shell work dir with the exec bit and
     * runs it. [args] is an optional single argument string (e.g.
     * "--preflight"). Exit code arrives via onComplete. */
    void runProbeBinary(String path, @nullable String args, IGhostlockCallback callback) = 8;
    /* ---- Vendored ChaYeWuu backends (CVE-2026-99491 / CVE-2026-64560) ----
     * exploitId: "wacomuaf" | "prague64560" (see CveBackendCatalog). The
     * kernel/device whitelist is enforced shell-side before anything is
     * staged: these cores hardcode one kernel build's offsets, so a mismatch
     * must be a clean refusal, never a garbage-address write. */
    void runCveBackend(String exploitId, @nullable String managerApk, @nullable String ksudEntry, @nullable String managerPackage, IGhostlockCallback callback) = 9;
    /* Chunked upload of the user-imported KSU module image (.ko) for the
     * given backend; staged as <exploitId>-ko in the shell work dir and
     * passed to the core via KSU_MODULE. */
    void pushCvePayload(in byte[] chunk, int offset, int total, String exploitId) = 10;
    /* Drops the shell-side imported .ko of one backend (import removed
     * app-side, or a reconcile step before a run without a payload). */
    void clearCvePayload(String exploitId) = 11;
}
