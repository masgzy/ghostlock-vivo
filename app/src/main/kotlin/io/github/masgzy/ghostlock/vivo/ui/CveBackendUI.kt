package io.github.masgzy.ghostlock.vivo.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.masgzy.ghostlock.vivo.R
import io.github.masgzy.ghostlock.vivo.domain.model.CveBackendState
import io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.basic.rememberTopAppBarState
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Back
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.overScrollVertical
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

/**
 * Vendored ChaYeWuu backend (WACOM_UAF = CVE-2026-99491 JANUS-KSU /
 * PRAGUE_64560 = CVE-2026-64560 Prague-KSU) 配置页：门禁状态 + 可选 KSU
 * 模块载荷导入。两个 core 的偏移对同一个 6.12.69 内核构建写死，且没有
 * 运行时自愈，因此这里只呈现门禁预览（权威检查在 UserService shell 侧）
 * 和 .ko 导入；不提供任何内核白名单绕过开关。
 */
@Composable
internal fun CveBackendConfigScreen(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    Scaffold(
        topBar = {
            TopAppBar(
                title = stringResource(R.string.cve_config_title),
                scrollBehavior = scrollBehavior,
                navigationIcon = {
                    IconButton(onClick = actions::onCloseCveConfig) {
                        Icon(
                            imageVector = MiuixIcons.Back,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
            )
        },
    ) { paddingValues ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .scrollEndHaptic()
                .overScrollVertical()
                .nestedScroll(scrollBehavior.nestedScrollConnection),
            contentPadding = pageContentPadding(paddingValues),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val backend = state.cveBackend
            item(key = "chain") {
                SmallTitle(
                    text = stringResource(
                        when (state.exploitChain) {
                            ExploitChain.WACOM_UAF -> R.string.exploit_chain_wacomuaf
                            ExploitChain.PRAGUE_64560 -> R.string.exploit_chain_prague64560
                            else -> R.string.cve_config_title
                        },
                    ),
                )
            }
            item(key = "gate") {
                Card {
                    Column {
                        GateRow(
                            label = stringResource(R.string.cve_gate_binary),
                            value = when {
                                backend == null -> stringResource(R.string.cve_config_summary_idle)
                                backend.binaryAvailable -> stringResource(
                                    R.string.cve_gate_binary_ok,
                                    formatCveBackendSize(backend.binarySizeBytes),
                                )
                                else -> stringResource(R.string.cve_gate_binary_missing)
                            },
                        )
                        GateRow(
                            label = stringResource(R.string.cve_gate_kernel),
                            value = when {
                                backend == null -> "—"
                                backend.kernelWhitelisted ->
                                    backend.kernelRelease.ifEmpty { "—" }
                                else ->
                                    backend.kernelRelease.ifEmpty { "?" } + " " +
                                        stringResource(R.string.cve_gate_kernel_mismatch)
                            },
                        )
                        GateRow(
                            label = stringResource(R.string.cve_gate_device),
                            value = stringResource(R.string.cve_gate_device_shell),
                        )
                    }
                }
            }
            item(key = "firmware") {
                Card {
                    Column {
                        Text(
                            text = stringResource(R.string.cve_firmware_parse_title),
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Medium,
                            color = MiuixTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = stringResource(R.string.cve_firmware_note),
                            modifier = Modifier.padding(horizontal = 16.dp),
                            fontSize = 12.sp,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                    }
                    ArrowPreference(
                        title = stringResource(R.string.cve_firmware_package_title),
                        summary = stringResource(R.string.cve_firmware_package_summary),
                        onClick = actions::onParseCveFirmwarePackage,
                    )
                    ArrowPreference(
                        title = stringResource(R.string.cve_firmware_image_title),
                        summary = stringResource(R.string.cve_firmware_image_summary),
                        onClick = actions::onParseCveFirmwareImage,
                    )
                }
            }
            item(key = "payload") {
                Card {
                    Column {
                        val payloadText = when {
                            backend == null -> stringResource(R.string.cve_payload_none)
                            backend.payloadImported -> stringResource(
                                R.string.cve_payload_present,
                                formatCveBackendSize(backend.payloadSizeBytes),
                            )
                            backend.autoLateLoadAvailable -> stringResource(
                                R.string.cve_payload_auto,
                                backend.autoLateLoadManager
                                    ?: stringResource(R.string.cve_payload_auto_manager),
                            )
                            else -> stringResource(R.string.cve_payload_none)
                        }
                        Text(
                            text = stringResource(R.string.cve_payload_label),
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Medium,
                            color = MiuixTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = payloadText,
                            modifier = Modifier.padding(horizontal = 16.dp),
                            fontSize = 12.sp,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                        ArrowPreference(
                            title = stringResource(R.string.cve_payload_import),
                            summary = stringResource(R.string.cve_payload_import_summary),
                            onClick = actions::onPickCvePayload,
                        )
                        if (backend?.payloadImported == true) {
                            ArrowPreference(
                                title = stringResource(R.string.cve_payload_remove),
                                summary = stringResource(R.string.cve_payload_remove_summary),
                                onClick = actions::onRemoveCvePayload,
                            )
                        }
                    }
                }
            }
            item(key = "notes") {
                SmallTitle(text = stringResource(R.string.cve_notes_title))
            }
            item(key = "notes-card") {
                Card {
                    Text(
                        text = stringResource(R.string.cve_notes_body),
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Default,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                }
            }
            item(key = "bottom-space") {
                TextButton(
                    text = stringResource(R.string.action_back),
                    onClick = actions::onCloseCveConfig,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@Composable
private fun GateRow(label: String, value: String) {
    Text(
        text = "$label: $value",
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
        fontSize = 13.sp,
        fontFamily = FontFamily.Monospace,
        color = MiuixTheme.colorScheme.onSurface,
    )
}

private fun formatCveBackendSize(bytes: Long): String = when {
    bytes >= 1024 * 1024 -> String.format(java.util.Locale.US, "%.1f MB", bytes / 1048576.0)
    bytes >= 1024 -> "${bytes / 1024} KB"
    else -> "$bytes B"
}

/** Non-null view helper kept next to the screen that consumes it. */
internal fun CveBackendState?.orDefault(): CveBackendState? = this
