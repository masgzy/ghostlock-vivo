package io.github.masgzy.ghostlock.vivo.data

import io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain

/**
 * Static metadata of the vendored ChaYeWuu backends (third_party/wacomuaf,
 * third_party/prague64560). Both cores hardcode the offsets of a single
 * kernel build, so a run is only allowed when the device's kernel release
 * matches the build byte-exactly AND the device codename is one the upstream
 * project verified. The UserService re-checks both on the shell side before
 * staging anything — this catalog is what the UI reports and what the shell
 * side imports, never a substitute for the authoritative gate.
 */
object CveBackendCatalog {

    /** The shared GKI 6.12.69 build both vendored cores target. */
    const val PRAGUE_KERNEL_RELEASE = "6.12.69-android16-6-g586bfab1b9c5-abogki536749445-4k"

    /** Chain → the packaged jniLib core (static executable, staged by the runner). */
    val BINARY_NAME: Map<ExploitChain, String> = mapOf(
        ExploitChain.WACOM_UAF to "libwacomuaf.so",
        ExploitChain.PRAGUE_64560 to "libprague64560.so",
    )

    /** Stable shell-side id passed through the AIDL run call. */
    val EXPLOIT_ID: Map<ExploitChain, String> = mapOf(
        ExploitChain.WACOM_UAF to "wacomuaf",
        ExploitChain.PRAGUE_64560 to "prague64560",
    )

    /**
     * Device codenames each core was verified on upstream:
     * - JANUS-KSU (99491): prague (K90 Max) + yili (K Pad 2, same kernel build);
     * - Prague-KSU (64560): prague / dada (Xiaomi 15) / blazer (Pixel) share
     *   the kernel image layout (the binary carries all three profiles);
     *   yili would fail its exact-fingerprint gate, so it is not listed.
     * frankel is the gem5 QEMU target and is never allowed from the app.
     */
    val DEVICE_CODENAMES: Map<ExploitChain, Set<String>> = mapOf(
        ExploitChain.WACOM_UAF to setOf("prague", "yili"),
        ExploitChain.PRAGUE_64560 to setOf("prague", "dada", "blazer"),
    )

    /** The app-side stored KSU module payload (filesDir). */
    fun payloadFileName(chain: ExploitChain): String =
        "${EXPLOIT_ID.getValue(chain)}.ko.bin"

    fun isCveBackend(chain: ExploitChain): Boolean =
        chain == ExploitChain.WACOM_UAF || chain == ExploitChain.PRAGUE_64560

    fun byExploitId(exploitId: String): ExploitChain? =
        EXPLOIT_ID.entries.firstOrNull { it.value == exploitId }?.key

    fun kernelWhitelisted(chain: ExploitChain, kernelRelease: String): Boolean =
        kernelRelease == PRAGUE_KERNEL_RELEASE

    fun deviceWhitelisted(chain: ExploitChain, deviceCodename: String): Boolean =
        deviceCodename in DEVICE_CODENAMES.getValue(chain)
}
