package io.github.masgzy.ghostlock.vivo.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.masgzy.ghostlock.vivo.R
import top.yukonga.miuix.kmp.basic.ButtonDefaults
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
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.overScrollVertical
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

/**
 * 调试模式 screen — reachable only after the About page version row was
 * tapped 5 times (Android's developer-mode easter egg). The probe set is
 * the app's fixed diagnostic catalog (no custom commands): general
 * environment, the 43499/98260 chain prerequisites and the leak primitives
 * (98937 perf / 98499 uhid) that future backends depend on. Authorization
 * follows the debug shell toggle: Shizuku (shell, uid 2000) or the app's
 * own user.
 *
 * TEMPORARILY DISABLED (用户决策：用处不大). The probe catalog stays in
 * the ViewModel and the runner stays shell-side; the screen only explains
 * the state, so the entry can be re-enabled by deleting this early return
 * plus the debug_disabled_* strings. The on-device crashes of the two
 * vendored leak probes (98937 / 98499) and the Shizuku-grant display bug are
 * moot while nothing here can run.
 */
private const val DEBUG_MODE_DISABLED = true

@Composable
internal fun DebugScreen(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    Scaffold(
        topBar = {
            TopAppBar(
                title = stringResource(R.string.debug_mode_title),
                scrollBehavior = scrollBehavior,
                navigationIcon = {
                    IconButton(onClick = actions::onCloseDebug) {
                        Icon(
                            imageVector = MiuixIcons.Back,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
            )
        },
    ) { paddingValues ->
        if (DEBUG_MODE_DISABLED) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(paddingValues)
                    .padding(horizontal = 16.dp, vertical = 24.dp),
            ) {
                Text(
                    text = stringResource(R.string.debug_disabled_title),
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Medium,
                    color = MiuixTheme.colorScheme.onSurface,
                )
                Text(
                    text = stringResource(R.string.debug_disabled_body),
                    modifier = Modifier.padding(top = 8.dp),
                    fontSize = 13.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }
            return@Scaffold
        }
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
            item(key = "shell-auth") {
                Card {
                    SwitchPreference(
                        checked = state.debugShellAuthShizuku,
                        onCheckedChange = actions::onDebugShellAuthChanged,
                        title = stringResource(R.string.debug_shell_auth_title),
                        summary = stringResource(
                            if (state.debugShellAuthShizuku) {
                                R.string.debug_shell_auth_summary_on
                            } else {
                                R.string.debug_shell_auth_summary_off
                            },
                        ),
                    )
                }
            }
            val probes = state.debugProbes
            val groups = probes.map { it.groupRes }.distinct()
            groups.forEachIndexed { groupIndex, groupRes ->
                item(key = "group:$groupIndex") {
                    SmallTitle(text = stringResource(groupRes))
                }
                val groupProbes = probes.filter { it.groupRes == groupRes }
                items(groupProbes, key = { "probe:${it.id}" }) { probe ->
                    DebugProbeCard(
                        probe = probe,
                        result = state.debugProbeStates[probe.id],
                        onRun = { actions.onRunDebugProbe(probe.id) },
                        onCopy = { actions.onCopyProbeOutput(probe.id) },
                    )
                }
            }
            item(key = "bottom-space") {
                Spacer(Modifier.height(12.dp))
            }
        }
    }
}

@Composable
private fun DebugProbeCard(
    probe: DebugProbe,
    result: DebugProbeResult?,
    onRun: () -> Unit,
    onCopy: () -> Unit,
) {
    Card {
        Column {
            Text(
                text = stringResource(probe.titleRes),
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                fontSize = 16.sp,
                fontWeight = FontWeight.Medium,
                color = MiuixTheme.colorScheme.onSurface,
            )
            /* The command itself is part of the diagnostics: show it verbatim
             * so the output can be mapped to what ran. Binary probes show the
             * vendored PoC package name instead of a shell line. */
            Text(
                text = probe.binary?.let { binary ->
                    "\$ " + binary + " (" + stringResource(R.string.debug_probe_vendored_binary) + ")"
                } ?: ("\$ " + stringResource(probe.commandRes)),
                modifier = Modifier.padding(horizontal = 16.dp),
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
            )
            val output = result?.output.orEmpty()
            if (output.isNotEmpty()) {
                Text(
                    text = output,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = MiuixTheme.colorScheme.onSurface,
                )
            }
            val exitCode = result?.exitCode
            val running = result?.running == true
            if (exitCode != null && exitCode != 0 && !running) {
                Text(
                    text = stringResource(R.string.debug_probe_failed, exitCode),
                    modifier = Modifier.padding(horizontal = 16.dp),
                    fontSize = 12.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
            ) {
                if (!running && !result?.output.isNullOrBlank()) {
                    TextButton(
                        text = stringResource(R.string.debug_probe_copy),
                        enabled = true,
                        onClick = onCopy,
                    )
                    Spacer(Modifier.width(12.dp))
                }
                TextButton(
                    text = stringResource(R.string.debug_probe_run),
                    enabled = !running,
                    colors = ButtonDefaults.textButtonColorsPrimary(),
                    onClick = onRun,
                )
            }
        }
    }
}
