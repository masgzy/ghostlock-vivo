package io.github.masgzy.ghostlock.vivo.shizuku;

import io.github.masgzy.ghostlock.vivo.shizuku.IGhostlockCallback;
import io.github.masgzy.ghostlock.vivo.shizuku.IGhostlockStatusCallback;

interface IGhostlockUserService {
    void destroy() = 16777114;
    /* postChain: 后利用链 wire value ("full" | "script" | "permissive"; see
     * PostChain.wireName). "full" is the historical default. */
    void runExploit(int primaryCpu, int consumerCpu, boolean safeMode, boolean forceAttack, in byte[] profileBlob, @nullable String debugDir, String postChain, IGhostlockCallback callback, IGhostlockStatusCallback statusCallback) = 2;
    void runExploitAsManager(int primaryCpu, int consumerCpu, boolean safeMode, boolean forceAttack, in byte[] profileBlob, @nullable String debugDir, @nullable String managerPackage, String postChain, IGhostlockCallback callback, IGhostlockStatusCallback statusCallback) = 3;
    /* managerPackage: the app's chosen root manager, so the shell-side auto
     * resolution starts from the same package the user picked instead of the
     * built-in order.  exploitPath: utilization-path wire value
     * ("fake-cred" | "pipe-physrw"; see ExploitPath.wireName) — which t98260
     * endgame mode the run uses (argv "ksu" vs "physrw"). */
    void runTimerRoot(@nullable String managerApk, @nullable String ksudEntry, @nullable String managerPackage, @nullable String symsTable, boolean safeMode, boolean allowAnyKernel, String postChain, String exploitPath, IGhostlockCallback callback) = 4;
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
}
