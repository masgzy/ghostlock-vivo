package io.github.masgzy.ghostlock.vivo.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircleOutline
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.RemoveCircleOutline
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.masgzy.ghostlock.vivo.R
import io.github.masgzy.ghostlock.vivo.data.ManagerScanner
import io.github.masgzy.ghostlock.vivo.domain.model.CpuPair
import io.github.masgzy.ghostlock.vivo.domain.model.ExecutionFieldValue
import io.github.masgzy.ghostlock.vivo.domain.model.ExploitChain
import io.github.masgzy.ghostlock.vivo.domain.model.ExploitPath
import io.github.masgzy.ghostlock.vivo.domain.model.KsudLibraryEntry
import io.github.masgzy.ghostlock.vivo.domain.model.PostChain
import io.github.masgzy.ghostlock.vivo.domain.model.exploitPathOptions
import io.github.masgzy.ghostlock.vivo.domain.model.TimerRootArchivedTable
import io.github.masgzy.ghostlock.vivo.domain.model.TimerRootBinarySource
import io.github.masgzy.ghostlock.vivo.domain.model.ProfileFieldNode
import io.github.masgzy.ghostlock.vivo.domain.model.ShizukuStatus
import io.github.masgzy.ghostlock.vivo.domain.model.UserProfileFile
import io.github.masgzy.ghostlock.vivo.domain.model.postChainOptions
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.DropdownItem
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.ScrollBehavior
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.basic.TextField
import top.yukonga.miuix.kmp.basic.TextFieldDefaults
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.basic.rememberTopAppBarState
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Close
import top.yukonga.miuix.kmp.icon.extended.Copy
import top.yukonga.miuix.kmp.icon.extended.Delete
import top.yukonga.miuix.kmp.nav.core.NavBackStack
import top.yukonga.miuix.kmp.nav.core.NavDisplay
import top.yukonga.miuix.kmp.nav.core.NavDisplayEffects
import top.yukonga.miuix.kmp.nav.core.NavKey
import top.yukonga.miuix.kmp.nav.core.navBackStackOf
import top.yukonga.miuix.kmp.nav.core.rememberNavSystemCornerRadius
import top.yukonga.miuix.kmp.nav.transition.NavSwipeDirection
import top.yukonga.miuix.kmp.overlay.OverlayBottomSheet
import top.yukonga.miuix.kmp.overlay.OverlayDialog
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.preference.OverlaySpinnerPreference
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.darkColorScheme
import top.yukonga.miuix.kmp.theme.lightColorScheme
import top.yukonga.miuix.kmp.utils.PressFeedbackType
import top.yukonga.miuix.kmp.utils.overScrollVertical
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

data class GhostlockUiState(
    val deviceName: String = "",
    val kernelRelease: String = "",
    val socName: String = "",
    val kernelSupported: Boolean = false,
    val shizukuEnabled: Boolean = false,
    val shizukuStatus: ShizukuStatus = ShizukuStatus.NOT_REQUIRED,
    /** The loaded profile requires the Shizuku path for this kernel. */
    val recommendShizuku: Boolean = false,
    val running: Boolean = false,
    val cpuPairLabels: List<String> = emptyList(),
    val cpuPairIndex: Int = 0,
    /** CPU pair from the resolved profile when it differs from the device pick. */
    val customCpuPair: CpuPair? = null,
    val safeModeEnabled: Boolean = false,
    val forceAttackTestEnabled: Boolean = false,
    val tcpRouteEnabled: Boolean = true,
    val compact: Boolean = false,
    val executionSheetVisible: Boolean = false,
    val executionSheetDismissible: Boolean = false,
    val dialogVisible: Boolean = false,
    val dialogType: DialogType = DialogType.NONE,
    val dialogTitleRes: Int = 0,
    val dialogMessage: String = "",
    val dialogMessageRes: Int = 0,
    val dialogItems: List<String> = emptyList(),
    val dialogItemResIds: List<Int> = emptyList(),
    val dialogCurrentItemIndex: Int = -1,
    val dialogInput: String = "",
    val dialogConfirmLabelRes: Int = R.string.parse_start,
    /** CONFIRM dialog: render the confirm action in the danger (red) style —
     * used by the binary-import warning where the suggested action is the
     * risky one and must not read as the accent-coloured default. */
    val dialogDangerConfirm: Boolean = false,
    /** Documentation URL shown as an extra button on a NOTICE dialog. */
    val dialogDocUrl: String? = null,
    val overwriteDialogVisible: Boolean = false,
    val overwriteMessage: String = "",
    val logLines: List<GhostlockLogLine> = emptyList(),
    val executionRelease: String = "",
    val executionHasProfile: Boolean = false,
    val executionFields: List<ExecutionFieldValue> = emptyList(),
    val executionEditing: Map<String, String> = emptyMap(),
    val advancedScreenVisible: Boolean = false,
    val debugExportEnabled: Boolean = true,
    val debugExportLocation: String = "",
    val debugKernelLogEnabled: Boolean = true,
    /** vr.ko bypass disable (non-vivo/iQOO devices; untested elsewhere). */
    val vrGuardDisabled: Boolean = false,
    /** Unlocked by tapping the version row on the About page 5 times. */
    val debugModeUnlocked: Boolean = false,
    val debugScreenVisible: Boolean = false,
    /** true = probes run via Shizuku (shell uid 2000), false = app user. */
    val debugShellAuthShizuku: Boolean = true,
    val debugProbes: List<DebugProbe> = emptyList(),
    val debugProbeStates: Map<String, DebugProbeResult> = emptyMap(),
    val aboutVisible: Boolean = false,
    val parametersVisible: Boolean = false,
    val profileOverrideVisible: Boolean = false,
    val advancedOverrideVisible: Boolean = false,
    /** Stored document edited by the open session; null for the builtin. */
    val editTargetName: String? = null,
    val profileOverrideRelease: String = "",
    val profileOverrideRoots: List<ProfileFieldNode> = emptyList(),
    val profileOverrideEditing: Map<String, String> = emptyMap(),
    /** Controller-reported geometry violations, dotted paths. */
    val profileInvalidPaths: Set<String> = emptySet(),
    /** Explicit route from the profile; null means geometry inference. */
    val profileRoute: String? = null,
    /** Declared fallback route; null/"none" means disabled. */
    val profileFallback: String? = null,
    /** Manually selected builtin source; null means automatic matching. */
    val activeBuiltinProfile: String? = null,
    val builtinScreenVisible: Boolean = false,
    /** Unfilled reference templates, listed separately on the builtin picker. */
    val builtinTemplates: List<String> = emptyList(),
    /** Builtin releases sorted by similarity to the device kernel. */
    val builtinProfiles: List<String> = emptyList(),
    val loadConfigVisible: Boolean = false,
    /** Verbatim documents in the user profile folder, newest first. */
    val userProfiles: List<UserProfileFile> = emptyList(),
    /** Loaded user document feeding the imported layer; null means none. */
    val activeUserProfile: String? = null,
    /** File name of the open user-profile detail screen, null when closed. */
    val userProfileDetail: String? = null,
    val userProfileRenameTarget: String? = null,
    val userProfileDeleteTarget: String? = null,
    val managerCandidates: List<ManagerScanner.Candidate> = emptyList(),
    val selectedManagerPackage: String? = null,
    val managerPickerVisible: Boolean = false,
    /** Selected exploit chain (43499 native / 98260 t98260). */
    val exploitChain: ExploitChain = ExploitChain.GHOSTLOCK,
    /** Selected post-exploitation chain, persisted per exploit chain. */
    val postChain: PostChain = PostChain.FULL,
    /** Selected utilization path (fake-cred / pipe-physrw), persisted per
     * exploit chain; TIMER_ROOT offers both, GHOSTLOCK is fake-cred only. */
    val exploitPath: ExploitPath = ExploitPath.FAKE_CRED,
    /** lib/arm64-v8a entries of the selected manager APK. */
    val ksudEntries: List<KsudLibraryEntry> = emptyList(),
    val ksudPickerVisible: Boolean = false,
    val ksudSelectedEntry: String? = null,
    /** TimerRoot (98260) config screen. */
    val timerRootConfigVisible: Boolean = false,
    /** TimerRoot 配置 → 加载配置 子页。 */
    val timerRootLoadConfigVisible: Boolean = false,
    /** TimerRoot 配置 → 加载配置 → 指定加载 子页（radio 列表）。 */
    val timerRootTablePickerVisible: Boolean = false,
    /** TimerRoot 配置 → 编辑配置 子页。 */
    val timerRootEditVisible: Boolean = false,
    /** TimerRoot 配置 → 配置文档 子页（占位）。 */
    val timerRootDocsVisible: Boolean = false,
    /** 编辑配置页的字段（off.* 几何与硬目标）。 */
    val timerRootEditFields: List<TimerRootSymsField> = emptyList(),
    val timerRootEditDirty: Boolean = false,
    val timerRootBinaryAvailable: Boolean = false,
    val timerRootBinarySource: TimerRootBinarySource = TimerRootBinarySource.MISSING,
    val timerRootBinarySize: Long = 0,
    val timerRootSymsRelease: String? = null,
    val timerRootSymsSymbols: Int = 0,
    val timerRootSymsGeometryKeys: Int = 0,
    val timerRootSymsGeometryEssential: Int = 0,
    /** Archived tables of the 98260 chain (加载配置 → 指定加载). */
    val timerRootTables: List<TimerRootArchivedTable> = emptyList(),
    /** IC_ALLOW_ANY_KERNEL gate for the TimerRoot chain. */
    val timerRootAllowAnyKernel: Boolean = false,
    /** Auto-open the root manager after a successful escalation (both chains). */
    val launchManagerOnSuccess: Boolean = true,
)

enum class DialogType { NONE, LIST, INPUT, CONFIRM, NOTICE, VENDOR_BOOT }

/**
 * One built-in debug-mode probe. Shell probes carry [commandRes]; vendored
 * PoC binary probes carry [binary] (the packaged jniLib name) instead.
 */
data class DebugProbe(
    val id: String,
    val titleRes: Int,
    val groupRes: Int,
    val commandRes: Int = 0,
    /** Packaged jniLib name of a vendored PoC probe (null = shell command). */
    val binary: String? = null,
    /** Optional single argument string passed to a binary probe. */
    val args: String? = null,
)

/** Last outcome of one debug probe: streaming while running, then the
 * captured output plus the exit code (null = never run / cancelled). */
data class DebugProbeResult(
    val running: Boolean = false,
    val output: String = "",
    val exitCode: Int? = null,
)

data class GhostlockLogLine(val text: String, val color: Int)

/** One editable line of the staged ic-syms table (编辑配置页). */
data class TimerRootSymsField(
    val key: String,
    /** Field label shown to the user (off.xxx 或符号名)。 */
    val label: String,
    val value: String,
    /** true = off.* geometry; false = the hard target symbol. */
    val isGeometry: Boolean,
)

interface GhostlockActions {
    fun onRun()
    fun onProfileInvalid()
    fun onStatusClick()
    fun onCloseExecutionSheet()
    fun onCopyLogs()
    fun onClearLogs()
    fun onImportOffsetsHocon()
    fun onImportOffsetsJson()
    fun onDocumentsResult(request: DocumentRequest, uris: List<String>)
    fun onParseOta()
    fun onParseImage()
    fun onCpuPairSelected(index: Int)
    fun onSafeModeChanged(enabled: Boolean)
    fun onForceAttackTestChanged(enabled: Boolean)
    fun onShizukuChanged(enabled: Boolean)
    fun onOpenManagerPicker()
    fun onCloseManagerPicker()
    fun onManagerSelected(pkg: String?)
    fun onExploitChainSelected(index: Int)
    /** 后利用链选择（每链独立持久化，默认 FULL）。 */
    fun onPostChainSelected(index: Int)

    fun onExploitPathSelected(index: Int)
    fun onOpenKsudLibraryPicker()
    fun onCloseKsudLibraryPicker()
    fun onKsudLibrarySelected(entry: String?)
    fun onOpenTimerRootConfig()
    fun onCloseTimerRootConfig()
    fun onOpenTimerRootLoadConfig()
    fun onCloseTimerRootLoadConfig()
    /** 加载配置 → 指定加载：radio 列表（自动 + 存档表）。 */
    fun onOpenTimerRootTablePicker()
    fun onCloseTimerRootTablePicker()
    /** null = 自动（按本机内核匹配存档表），非空 = 指定加载该表。 */
    fun onSelectTimerRootTable(release: String?)
    fun onOpenTimerRootEdit()
    fun onCloseTimerRootEdit()
    fun onTimerRootFieldChanged(index: Int, value: String)
    fun onSaveTimerRootEdits()
    fun onRevertTimerRootEdits()
    fun onOpenTimerRootDocs()
    fun onCloseTimerRootDocs()
    fun onPickTimerRootBinary()
    fun onPickTimerRootSyms()
    /** 解析全量包: choose a local OTA zip / payload.bin or a remote link. */
    fun onParseTimerRootFullPackage()
    /** 解析本地镜像: choose payload.bin or boot.img. */
    fun onParseTimerRootImageSource()
    fun onImportTimerRootBinary(uri: String)
    fun onImportTimerRootSyms(uri: String)
    fun onExportTimerRootSyms()
    fun onRemoveTimerRootBinary()
    fun onSetTimerRootAllowAnyKernel(enabled: Boolean)
    fun onSetLaunchManagerOnSuccess(enabled: Boolean)
    fun onDialogItemSelected(index: Int)

    /** Confirm button of the vivo/iQOO vendor_boot prompt: open the picker. */
    fun onVendorBootImport()
    fun onDialogInputChange(value: String)
    fun onDialogConfirm(value: String)
    fun onDialogDismiss()
    fun onDialogDismissFinished()
    fun onOverwriteConfirm()
    fun onOverwriteDismiss()
    fun onExecutionFieldChanged(path: String, value: String)
    fun onRouteChanged(index: Int)
    fun onFallbackChanged(index: Int)
    fun onExportProfile()
    fun onSaveProfileEdits()
    fun onSaveProfileAs()
    fun onExportProfileEdits()
    fun onRevertProfileEdits()
    fun onOpenAdvanced()
    fun onCloseAdvanced()
    fun onShowAbout()
    fun onCloseAbout()
    fun onDebugExportChanged(enabled: Boolean)
    fun onDebugExportLocationPick()
    fun onDebugKernelLogChanged(enabled: Boolean)
    /** 调试模式（关于页连击解锁）: entry + probe runner。 */
    fun onOpenDebug()
    fun onCloseDebug()
    fun onVrGuardDisableChanged(enabled: Boolean)
    fun onDebugShellAuthChanged(useShizuku: Boolean)
    fun onRunDebugProbe(id: String)
    /** 复制一个探测的完整输出（含调用行）到剪贴板。 */
    fun onCopyProbeOutput(id: String)
    /** 关于页版本号连击（5 次切换调试模式解锁状态）。 */
    fun onAboutVersionTap()
    fun onOpenParameters()
    fun onCloseParameters()
    fun onOpenLoadConfig()
    fun onCloseLoadConfig()
    fun onOpenUserProfileDetail(name: String)
    fun onCloseUserProfileDetail()
    fun onLoadUserProfile(name: String)
    fun onUnloadUserProfile()
    fun onEditUserProfile(name: String)
    fun onUserProfileRename(name: String)
    fun onUserProfileExport(name: String)
    fun onConvertUserProfile(name: String)
    fun onUserProfileDelete(name: String)
    fun onUserProfileDeleteConfirm()
    fun onUserProfileDeleteDismiss()
    fun onOpenBuiltinProfiles()
    fun onCloseBuiltinProfiles()
    fun onSelectBuiltinProfile(release: String?)
    fun onOpenProfileOverrides()
    fun onCloseProfileOverrides()
    fun onOpenAdvancedOverrides()
    fun onCloseAdvancedOverrides()
    fun onProfileOverrideChanged(path: String, value: String)
}

internal sealed interface GhostlockScreen : NavKey {
    data object Main : GhostlockScreen
    data object Advanced : GhostlockScreen
    data object About : GhostlockScreen
    data object Parameters : GhostlockScreen
    data object LoadConfig : GhostlockScreen
    data object Builtin : GhostlockScreen
    data class UserProfileDetail(val name: String) : GhostlockScreen
    data object ProfileOverride : GhostlockScreen
    data object AdvancedOverride : GhostlockScreen
    data object TimerRootConfig : GhostlockScreen
    data object TimerRootLoadConfig : GhostlockScreen
    data object TimerRootTablePicker : GhostlockScreen
    data object TimerRootEdit : GhostlockScreen
    data object TimerRootDocs : GhostlockScreen
    data object Debug : GhostlockScreen
}

internal fun navigationPath(state: GhostlockUiState): List<GhostlockScreen> {
    val path = mutableListOf<GhostlockScreen>(GhostlockScreen.Main)
    /* The TimerRoot config is reachable from the main page directly (the
     * TimerRoot 配置 entry) and from Advanced (the 98260 配置 row below
     * 参数配置); the same flag drives both. */
    if (state.timerRootConfigVisible && !state.advancedScreenVisible) {
        path += GhostlockScreen.TimerRootConfig
        if (state.timerRootLoadConfigVisible) {
            path += GhostlockScreen.TimerRootLoadConfig
            if (state.timerRootTablePickerVisible) path += GhostlockScreen.TimerRootTablePicker
        }
        if (state.timerRootEditVisible) path += GhostlockScreen.TimerRootEdit
        if (state.timerRootDocsVisible) path += GhostlockScreen.TimerRootDocs
        return path
    }
    if (!state.advancedScreenVisible) return path
    path += GhostlockScreen.Advanced
    if (state.aboutVisible) {
        path += GhostlockScreen.About
        return path
    }
    if (state.debugScreenVisible) {
        path += GhostlockScreen.Debug
        return path
    }
    if (state.timerRootConfigVisible) {
        path += GhostlockScreen.TimerRootConfig
        if (state.timerRootLoadConfigVisible) {
            path += GhostlockScreen.TimerRootLoadConfig
            if (state.timerRootTablePickerVisible) path += GhostlockScreen.TimerRootTablePicker
        }
        if (state.timerRootEditVisible) path += GhostlockScreen.TimerRootEdit
        if (state.timerRootDocsVisible) path += GhostlockScreen.TimerRootDocs
        return path
    }
    if (!state.parametersVisible) return path
    path += GhostlockScreen.Parameters
    if (state.loadConfigVisible) {
        path += GhostlockScreen.LoadConfig
        when {
            state.builtinScreenVisible -> path += GhostlockScreen.Builtin
            state.userProfileDetail != null ->
                path += GhostlockScreen.UserProfileDetail(state.userProfileDetail)
        }
    }
    if (state.profileOverrideVisible) {
        path += GhostlockScreen.ProfileOverride
        if (state.advancedOverrideVisible) path += GhostlockScreen.AdvancedOverride
    }
    return path
}

internal fun syncNavigationPath(backStack: NavBackStack, desired: List<GhostlockScreen>) {
    var common = 0
    while (common < backStack.size && common < desired.size &&
        backStack[common] == desired[common]
    ) {
        common++
    }
    while (backStack.size > common) backStack.removeAt(backStack.lastIndex)
    backStack.addAll(desired.drop(common))
}

private fun closeScreen(screen: GhostlockScreen, actions: GhostlockActions) {
    when (screen) {
        GhostlockScreen.Main -> Unit
        GhostlockScreen.Advanced -> actions.onCloseAdvanced()
        GhostlockScreen.About -> actions.onCloseAbout()
        GhostlockScreen.Parameters -> actions.onCloseParameters()
        GhostlockScreen.LoadConfig -> actions.onCloseLoadConfig()
        GhostlockScreen.Builtin -> actions.onCloseBuiltinProfiles()
        is GhostlockScreen.UserProfileDetail -> actions.onCloseUserProfileDetail()
        GhostlockScreen.ProfileOverride -> actions.onCloseProfileOverrides()
        GhostlockScreen.AdvancedOverride -> actions.onCloseAdvancedOverrides()
        GhostlockScreen.TimerRootConfig -> actions.onCloseTimerRootConfig()
        GhostlockScreen.TimerRootLoadConfig -> actions.onCloseTimerRootLoadConfig()
        GhostlockScreen.TimerRootTablePicker -> actions.onCloseTimerRootTablePicker()
        GhostlockScreen.TimerRootEdit -> actions.onCloseTimerRootEdit()
        GhostlockScreen.TimerRootDocs -> actions.onCloseTimerRootDocs()
        GhostlockScreen.Debug -> actions.onCloseDebug()
    }
}

@Composable
internal fun GhostlockApp(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    MiuixTheme(
        colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme(),
    ) {
        val desiredPath = navigationPath(state)
        val backStack = remember {
            navBackStackOf(GhostlockScreen.Main).apply { addAll(desiredPath.drop(1)) }
        }
        LaunchedEffect(desiredPath) { syncNavigationPath(backStack, desiredPath) }
        val swipeBack = if (LocalLayoutDirection.current == LayoutDirection.Rtl) {
            NavSwipeDirection.RightToLeft
        } else {
            NavSwipeDirection.LeftToRight
        }
        Scaffold(modifier = Modifier.fillMaxSize()) { _ ->
            Box(modifier = Modifier.fillMaxSize()) {
                NavDisplay(
                    backStack = backStack,
                    modifier = Modifier.fillMaxSize(),
                    effects = NavDisplayEffects(cornerClipRadius = rememberNavSystemCornerRadius()),
                    onBack = {
                        when {
                            state.executionSheetVisible -> {
                                if (state.executionSheetDismissible) actions.onCloseExecutionSheet()
                            }

                            state.overwriteDialogVisible -> actions.onOverwriteDismiss()
                            state.dialogVisible -> actions.onDialogDismiss()
                            state.userProfileDeleteTarget != null -> actions.onUserProfileDeleteDismiss()
                            else -> {
                                val screen = backStack.lastOrNull() as? GhostlockScreen
                                if (screen != null && screen != GhostlockScreen.Main) {
                                    closeScreen(screen, actions)
                                    backStack.removeAt(backStack.lastIndex)
                                }
                            }
                        }
                    },
                ) {
                    entry<GhostlockScreen.Main>(swipeDismiss = NavSwipeDirection.None) {
                        MainScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.Advanced>(swipeDismiss = swipeBack) {
                        AdvancedScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.About>(swipeDismiss = swipeBack) {
                        AboutScreen(onBack = actions::onCloseAbout, onVersionTap = actions::onAboutVersionTap)
                    }
                    entry<GhostlockScreen.Parameters>(swipeDismiss = swipeBack) {
                        ParameterScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.LoadConfig>(swipeDismiss = swipeBack) {
                        LoadConfigScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.Builtin>(swipeDismiss = swipeBack) {
                        BuiltinProfileScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.UserProfileDetail>(swipeDismiss = swipeBack) { screen ->
                        UserProfileDetailScreen(state = state, actions = actions, name = screen.name)
                    }
                    entry<GhostlockScreen.ProfileOverride>(swipeDismiss = swipeBack) {
                        ProfileOverrideScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.AdvancedOverride>(swipeDismiss = swipeBack) {
                        AdvancedOverrideScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.TimerRootConfig>(swipeDismiss = swipeBack) {
                        TimerRootConfigScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.TimerRootLoadConfig>(swipeDismiss = swipeBack) {
                        TimerRootLoadConfigScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.TimerRootTablePicker>(swipeDismiss = swipeBack) {
                        TimerRootTablePickerScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.TimerRootEdit>(swipeDismiss = swipeBack) {
                        TimerRootEditScreen(state = state, actions = actions)
                    }
                    entry<GhostlockScreen.TimerRootDocs>(swipeDismiss = swipeBack) {
                        TimerRootDocsScreen(onBack = actions::onCloseTimerRootDocs)
                    }
                    entry<GhostlockScreen.Debug>(swipeDismiss = swipeBack) {
                        DebugScreen(state = state, actions = actions)
                    }
                }
                GhostlockDialog(state = state, actions = actions)
                GhostlockOverwriteDialog(state = state, actions = actions)
                GhostlockExecutionSheet(state = state, actions = actions)
                GhostlockManagerPickerSheet(state = state, actions = actions)
                KsudLibraryPickerSheet(state = state, actions = actions)
            }
        }
    }
}

@Composable
private fun MainScreen(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        topBar = {
            TopAppBar(
                title = "GhostLock",
                scrollBehavior = scrollBehavior,
            )
        },
    ) { paddingValues ->
        MainContent(
            state = state,
            actions = actions,
            scrollBehavior = scrollBehavior,
            scaffoldPadding = paddingValues,
            modifier = Modifier.fillMaxSize(),
        )
    }
}

@Composable
internal fun pageContentPadding(
    scaffoldPadding: PaddingValues,
    top: Dp = 8.dp,
    bottom: Dp = 12.dp,
    horizontalMin: Dp = 12.dp,
): PaddingValues {
    val windowWidth = with(LocalDensity.current) {
        LocalWindowInfo.current.containerSize.width.toDp()
    }
    val horizontal = ((windowWidth - 800.dp) / 2).coerceAtLeast(horizontalMin)
    return PaddingValues(
        start = horizontal,
        end = horizontal,
        top = scaffoldPadding.calculateTopPadding() + top,
        bottom = scaffoldPadding.calculateBottomPadding() + bottom,
    )
}

@Composable
private fun GhostlockExecutionSheet(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    OverlayBottomSheet(
        show = state.executionSheetVisible,
        title = stringResource(R.string.log_title),
        allowDismiss = state.executionSheetDismissible,
        onDismissRequest = actions::onCloseExecutionSheet,
        startAction = {
            /* OverlayBottomSheet lays startAction out inside a Box, so two bare
             * IconButtons would stack on the same spot; keep them side by side. */
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                IconButton(onClick = actions::onCopyLogs) {
                    Icon(
                        imageVector = MiuixIcons.Copy,
                        contentDescription = stringResource(R.string.action_copy),
                        tint = MiuixTheme.colorScheme.onBackground,
                    )
                }
                IconButton(onClick = actions::onClearLogs) {
                    Icon(
                        imageVector = MiuixIcons.Delete,
                        contentDescription = stringResource(R.string.action_clear_logs),
                        tint = MiuixTheme.colorScheme.onBackground,
                    )
                }
            }
        },
        endAction = {
            IconButton(
                enabled = state.executionSheetDismissible,
                onClick = actions::onCloseExecutionSheet,
            ) {
                Icon(
                    imageVector = MiuixIcons.Close,
                    contentDescription = stringResource(R.string.action_close),
                )
            }
        },
        content = {
            LogPanel(
                lines = state.logLines,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 240.dp, max = 520.dp)
                    .navigationBarsPadding(),
            )
        },
    )
}

@Composable
private fun GhostlockManagerPickerSheet(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    OverlayBottomSheet(
        show = state.managerPickerVisible,
        title = stringResource(R.string.manager_picker_title),
        onDismissRequest = actions::onCloseManagerPicker,
        content = {
            var showAll by remember { mutableStateOf(false) }
            // Auto stays first so a saved selection can always be cleared,
            // even when no manager app was found at all.
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 480.dp)
                    .navigationBarsPadding()
                    .selectableGroup(),
            ) {
                item {
                    ManagerPickerRow(
                        title = stringResource(R.string.manager_summary_auto),
                        subtitle = null,
                        icon = null,
                        selected = state.selectedManagerPackage == null,
                    ) { actions.onManagerSelected(null) }
                }
                if (state.managerCandidates.isEmpty()) {
                    item {
                        Text(
                            text = stringResource(R.string.manager_picker_empty),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 24.dp),
                            textAlign = TextAlign.Center,
                            color = MiuixTheme.colorScheme.onBackgroundVariant,
                        )
                    }
                } else {
                    val compatible = state.managerCandidates.filter { it.hasKsud }
                    val incompatible = state.managerCandidates.filterNot { it.hasKsud }
                    val visibleIncompatible = if (showAll) incompatible else emptyList()
                    items(compatible, key = { it.packageName }) { candidate ->
                        ManagerPickerRow(
                            title = candidate.label,
                            subtitle = candidate.packageName,
                            icon = candidate,
                            selected = state.selectedManagerPackage == candidate.packageName,
                        ) { actions.onManagerSelected(candidate.packageName) }
                    }
                    items(visibleIncompatible, key = { it.packageName }) { candidate ->
                        ManagerPickerRow(
                            title = candidate.label,
                            subtitle = stringResource(R.string.manager_no_ksud),
                            icon = candidate,
                            selected = state.selectedManagerPackage == candidate.packageName,
                            muted = true,
                        ) { actions.onManagerSelected(candidate.packageName) }
                    }
                    if (incompatible.isNotEmpty()) {
                        item {
                            TextButton(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 8.dp, bottom = 4.dp),
                                text = stringResource(
                                    if (showAll) R.string.manager_hide_all else R.string.manager_show_all,
                                ),
                                onClick = { showAll = !showAll },
                            )
                        }
                    }
                }
            }
        },
    )
}

@Composable
private fun ManagerPickerRow(
    title: String,
    subtitle: String?,
    icon: ManagerScanner.Candidate?,
    selected: Boolean,
    muted: Boolean = false,
    onClick: () -> Unit,
) {
    val context = LocalContext.current
    val pm = context.packageManager
    val imageBitmap = remember(icon) {
        icon?.let { candidate ->
            runCatching {
                val drawable = pm.getApplicationIcon(candidate.packageName)
                val width = maxOf(drawable.intrinsicWidth, 1)
                val height = maxOf(drawable.intrinsicHeight, 1)
                android.graphics.Bitmap.createBitmap(width, height, android.graphics.Bitmap.Config.ARGB_8888).also { bitmap ->
                    drawable.setBounds(0, 0, width, height)
                    drawable.draw(android.graphics.Canvas(bitmap))
                }
            }.getOrNull()
        }?.asImageBitmap()
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .selectable(
                selected = selected,
                role = Role.RadioButton,
                onClick = onClick,
            )
            .padding(horizontal = 24.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (imageBitmap != null) {
            Image(
                bitmap = imageBitmap,
                contentDescription = null,
                modifier = Modifier
                    .size(40.dp)
                    .padding(end = 0.dp),
            )
            Spacer(Modifier.width(12.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                color = if (muted) MiuixTheme.colorScheme.onBackgroundVariant else MiuixTheme.colorScheme.onBackground,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MiuixTheme.textStyles.footnote1,
                    color = MiuixTheme.colorScheme.onBackgroundVariant,
                )
            }
        }
        if (selected) {
            Spacer(Modifier.width(8.dp))
            Icon(
                imageVector = Icons.Rounded.CheckCircleOutline,
                contentDescription = null,
                tint = MiuixTheme.colorScheme.primary,
            )
        }
    }
}

@Composable
private fun GhostlockDialog(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    OverlayDialog(
        show = state.dialogVisible,
        title = if (state.dialogType == DialogType.NONE) null else stringResource(state.dialogTitleRes),
        onDismissRequest = actions::onDialogDismiss,
        onDismissFinished = actions::onDialogDismissFinished,
        content = {
            when (state.dialogType) {
                DialogType.LIST -> {
                    val items = state.dialogItems.ifEmpty { state.dialogItemResIds.map { stringResource(it) } }
                    items.forEachIndexed { index, item ->
                        TextButton(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(bottom = 12.dp),
                            text = if (index == state.dialogCurrentItemIndex) {
                                stringResource(R.string.export_current_marker, item)
                            } else {
                                item
                            },
                            onClick = { actions.onDialogItemSelected(index) },
                        )
                    }
                    TextButton(
                        modifier = Modifier.fillMaxWidth(),
                        text = stringResource(R.string.cancel),
                        onClick = actions::onDialogDismiss,
                    )
                }

                DialogType.INPUT -> {
                    /* The dialog text round-trips through the StateFlow-backed UI state, and a
                     * plain String cannot carry the cursor across that hop: the first keystroke
                     * shows the character but leaves the caret behind it. Hold the full
                     * TextFieldValue locally so the selection survives recompositions and mirror
                     * the plain text to the view model for the confirm handlers. */
                    var dialogValue by remember(state.dialogVisible) {
                        mutableStateOf(TextFieldValue(state.dialogInput))
                    }
                    TextField(
                        value = dialogValue,
                        onValueChange = {
                            dialogValue = it
                            actions.onDialogInputChange(it.text)
                        },
                        label = stringResource(state.dialogMessageRes),
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 16.dp)
                    ) {
                        TextButton(
                            modifier = Modifier.weight(1f),
                            text = stringResource(R.string.cancel),
                            onClick = actions::onDialogDismiss,
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        TextButton(
                            modifier = Modifier.weight(1f),
                            text = stringResource(state.dialogConfirmLabelRes),
                            colors = ButtonDefaults.textButtonColorsPrimary(),
                            onClick = { actions.onDialogConfirm(state.dialogInput) },
                        )
                    }
                }

                DialogType.CONFIRM -> {
                    Text(
                        text = stringResource(state.dialogMessageRes),
                        modifier = Modifier.fillMaxWidth(),
                        style = MiuixTheme.textStyles.body2,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 16.dp),
                    ) {
                        TextButton(
                            modifier = Modifier.weight(1f),
                            text = stringResource(R.string.cancel),
                            onClick = actions::onDialogDismiss,
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        TextButton(
                            modifier = Modifier.weight(1f),
                            text = stringResource(state.dialogConfirmLabelRes),
                            colors = if (state.dialogDangerConfirm) {
                                /* The risky action wears the danger colour so it
                                 * cannot be confused with a suggested one. */
                                ButtonDefaults.textButtonColors(color = Color(0xFFE53935))
                            } else {
                                ButtonDefaults.textButtonColorsPrimary()
                            },
                            onClick = { actions.onDialogConfirm("") },
                        )
                    }
                }

                DialogType.NOTICE -> {
                    Text(
                        text = stringResource(state.dialogMessageRes),
                        modifier = Modifier.fillMaxWidth(),
                        style = MiuixTheme.textStyles.body2,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 16.dp),
                    ) {
                        state.dialogDocUrl?.let { docUrl ->
                            val uriHandler = LocalUriHandler.current
                            TextButton(
                                modifier = Modifier.weight(1f),
                                text = stringResource(R.string.dialog_open_guide),
                                onClick = { uriHandler.openUri(docUrl) },
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                        }
                        TextButton(
                            modifier = Modifier.weight(1f),
                            text = stringResource(R.string.dialog_dismiss),
                            colors = ButtonDefaults.textButtonColorsPrimary(),
                            onClick = actions::onDialogDismiss,
                        )
                    }
                }

                DialogType.VENDOR_BOOT -> {
                    Text(
                        text = stringResource(state.dialogMessageRes),
                        modifier = Modifier.fillMaxWidth(),
                        style = MiuixTheme.textStyles.body2,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                    /* Import carries the accent colour so it reads as the
                     * suggested action; cancel stays plain. */
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 16.dp),
                    ) {
                        TextButton(
                            modifier = Modifier.weight(1f),
                            text = stringResource(state.dialogConfirmLabelRes),
                            colors = ButtonDefaults.textButtonColorsPrimary(),
                            onClick = actions::onVendorBootImport,
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        TextButton(
                            modifier = Modifier.weight(1f),
                            text = stringResource(R.string.vivo_vendor_boot_cancel),
                            onClick = actions::onDialogDismiss,
                        )
                    }
                }

                DialogType.NONE -> Unit
            }
        },
    )
}

@Composable
private fun GhostlockOverwriteDialog(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    OverlayDialog(
        show = state.overwriteDialogVisible,
        title = stringResource(R.string.overwrite_title),
        summary = stringResource(R.string.overwrite_message, state.overwriteMessage),
        onDismissRequest = actions::onOverwriteDismiss,
        content = {
            Row(modifier = Modifier.fillMaxWidth()) {
                TextButton(
                    modifier = Modifier.weight(1f),
                    text = stringResource(R.string.cancel),
                    onClick = actions::onOverwriteDismiss,
                )
                Spacer(modifier = Modifier.width(12.dp))
                TextButton(
                    modifier = Modifier.weight(1f),
                    text = stringResource(R.string.overwrite_yes),
                    colors = ButtonDefaults.textButtonColorsPrimary(),
                    onClick = actions::onOverwriteConfirm,
                )
            }
        },
    )
}

@Composable
private fun MainContent(
    state: GhostlockUiState,
    actions: GhostlockActions,
    scrollBehavior: ScrollBehavior,
    scaffoldPadding: PaddingValues,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier
            .scrollEndHaptic()
            .overScrollVertical()
            .scrollEndHaptic()
            .fillMaxHeight()
            .nestedScroll(scrollBehavior.nestedScrollConnection)
            .imePadding(),
        contentPadding = pageContentPadding(scaffoldPadding),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item(key = "controls") {
            ControlPanel(
                state = state,
                actions = actions,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        item(key = "run") {
            /* Chain-aware run gate: the 98260/99491/64560 chains run a staged
             * external core through Shizuku in the shell domain (tracefs /
             * /dev/uhid are unreadable from an untrusted_app), so without a
             * READY Shizuku the button stays grey and the overlay explains
             * the gate instead of letting the run fail inside the runner.
             * The vendored ChaYeWuu cores additionally require the exact
             * hardcoded kernel build — the authoritative check runs
             * shell-side, this is the preview. */
            val externalChain = state.exploitChain != ExploitChain.GHOSTLOCK
            val externalSupported = when (state.exploitChain) {
                ExploitChain.TIMER_ROOT -> state.timerRootBinaryAvailable
                ExploitChain.GHOSTLOCK -> true
            }
            /* 98260 always escalates through Shizuku in the shell domain
             * (tracefs is unreadable from untrusted_app), so its run gate
             * cannot ride on the GhostLock chain's "use Shizuku" toggle --
             * only on a READY Shizuku. The GhostLock chain keeps its toggle
             * semantics. */
            val shizukuReady = if (state.exploitChain == ExploitChain.TIMER_ROOT) {
                state.shizukuStatus == ShizukuStatus.READY
            } else {
                state.shizukuEnabled && state.shizukuStatus == ShizukuStatus.READY
            }
            RunButton(
                running = state.running,
                supported = if (externalChain) {
                    externalSupported && shizukuReady
                } else {
                    state.kernelSupported &&
                            state.executionHasProfile &&
                            (!state.shizukuEnabled ||
                                    state.shizukuStatus == ShizukuStatus.READY)
                },
                profileValid = state.profileInvalidPaths.isEmpty(),
                labelRes = R.string.action_run,
                onClick = actions::onRun,
                onBlockedClick = when (state.exploitChain) {
                    ExploitChain.TIMER_ROOT -> actions::onOpenTimerRootConfig
                    ExploitChain.GHOSTLOCK -> actions::onProfileInvalid
                },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun ControlPanel(
    state: GhostlockUiState,
    actions: GhostlockActions,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier) {
        ActivationStatusCard(
            /* Chain-aware: with an external chain selected the card reports
             * that chain's readiness and opens its configuration instead of
             * the Ghostlock profile flow. */
            supported = when (state.exploitChain) {
                ExploitChain.TIMER_ROOT -> state.timerRootBinaryAvailable
                ExploitChain.GHOSTLOCK -> state.kernelSupported
            },
            profileAvailable = when (state.exploitChain) {
                ExploitChain.TIMER_ROOT -> state.timerRootSymsRelease != null
                ExploitChain.GHOSTLOCK -> state.executionHasProfile
            },
            profileValid = if (state.exploitChain == ExploitChain.GHOSTLOCK) {
                state.profileInvalidPaths.isEmpty()
            } else {
                true
            },
            shizukuEnabled = state.shizukuEnabled,
            shizukuStatus = state.shizukuStatus,
            recommendShizuku = state.recommendShizuku,
            timerRootChain = state.exploitChain == ExploitChain.TIMER_ROOT,
            onParametersClick = when (state.exploitChain) {
                ExploitChain.TIMER_ROOT -> actions::onOpenTimerRootConfig
                ExploitChain.GHOSTLOCK -> actions::onOpenParameters
            },
            onShizukuClick = actions::onStatusClick,
            modifier = Modifier.fillMaxWidth(),
        )
        if (state.exploitChain == ExploitChain.TIMER_ROOT) {
            /* 安静窗口提示 on the main screen, 98260 only: the same banner
             * the TimerRoot config screen shows, right below the readiness
             * card -- the chain's odds live or die with the boot quiet
             * window and the card alone does not say when to run. The
             * GhostLock (43499) chain has no timer spray, so it never sees
             * this banner. */
            TimerRootQuietWindowBanner(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 12.dp),
            )
        }
        DeviceInfoCard(
            deviceName = state.deviceName,
            socName = state.socName,
            kernelRelease = state.kernelRelease,
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 12.dp),
        )
        Card(modifier = modifier.padding(top = 12.dp)) {
            val chosenLabel = state.managerCandidates
                .firstOrNull { it.packageName == state.selectedManagerPackage }
                ?.label
                ?: state.selectedManagerPackage
            ArrowPreference(
                title = stringResource(R.string.manager_label),
                summary = chosenLabel ?: stringResource(R.string.manager_summary_auto),
                onClick = actions::onOpenManagerPicker,
            )
            if (chosenLabel != null) {
                ArrowPreference(
                    title = stringResource(R.string.ksud_library_label),
                    summary = state.ksudSelectedEntry?.substringAfterLast('/')
                        ?: stringResource(R.string.ksud_library_auto),
                    onClick = actions::onOpenKsudLibraryPicker,
                )
            }
            /* 漏洞利用链:Ghostlock(CVE-2026-43499) 原生管线 / TimerRoot
             * (CVE-2026-98260) 外部 t98260 二进制。置于 CPU 核心组上方:
             * 链的选择决定了下方哪些配置项有意义。 */
            OverlaySpinnerPreference(
                title = stringResource(R.string.exploit_chain_label),
                items = listOf(
                    DropdownItem(icon = null, title = stringResource(R.string.exploit_chain_ghostlock)),
                    DropdownItem(icon = null, title = stringResource(R.string.exploit_chain_timerroot)),
                ),
                selectedIndex = state.exploitChain.ordinal,
                onSelectedIndexChange = actions::onExploitChainSelected,
            )
            /* 后利用链: 拿到内核原语后的变现路径, 每条漏洞链单独保存。
             * 完整（默认）= 原有链（KSU late-load 接管）;
             * 仅 permissive = SELinux 宽容落地后立即停止——后续步骤一步不跑
             * (43499: W1 之后连 W1b scratch repair 都跳过; 98260: SELinux 阶段
             * + vr de-tag 之后停, de-tag 是退出前的卸雷, 不是提权步骤)。 */
            val postOptions = state.exploitChain.postChainOptions
            OverlaySpinnerPreference(
                title = stringResource(R.string.post_chain_label),
                items = postOptions.map { mode ->
                    DropdownItem(
                        icon = null,
                        title = stringResource(
                            when (mode) {
                                PostChain.FULL -> R.string.post_chain_full
                                PostChain.PERMISSIVE_ONLY -> R.string.post_chain_permissive
                            },
                        ),
                    )
                },
                selectedIndex = postOptions.indexOf(state.postChain).takeIf { it >= 0 } ?: 0,
                onSelectedIndexChange = actions::onPostChainSelected,
            )
            /* 利用路径 (utilization path): 内核写原语变现成 uid 0 的形式,
             * 仅 TimerRoot 提供两种 (fake-cred 原路径 / pipe-physrw 管道
             * 物理读写窗口 + 原地改 cred)。Ghostlock 只有原路径——它的
             * 写原语没有自己的 pipe 对象地址预言 (只写无读), 窗口无从瞄准。 */
            if (state.exploitChain == ExploitChain.TIMER_ROOT) {
                val pathOptions = state.exploitChain.exploitPathOptions
                OverlaySpinnerPreference(
                    title = stringResource(R.string.exploit_path_label),
                    items = pathOptions.map { path ->
                        DropdownItem(
                            icon = null,
                            title = stringResource(
                                when (path) {
                                    ExploitPath.FAKE_CRED -> R.string.exploit_path_fake_cred
                                    ExploitPath.PIPE_PHYSRW -> R.string.exploit_path_pipe_physrw
                                },
                            ),
                        )
                    },
                    selectedIndex = pathOptions.indexOf(state.exploitPath).takeIf { it >= 0 } ?: 0,
                    onSelectedIndexChange = actions::onExploitPathSelected,
                )
            }
            /* TimerRoot 配置: always reachable from the main page so the
             * table can be parsed/imported before switching the chain. The
             * summary reflects the staging state. */
            ArrowPreference(
                title = stringResource(R.string.timerroot_config_title),
                summary = stringResource(
                    when {
                        !state.timerRootBinaryAvailable -> R.string.timerroot_config_missing_binary
                        state.timerRootSymsRelease != null -> R.string.timerroot_config_ready
                        else -> R.string.timerroot_config_no_syms
                    },
                ),
                onClick = actions::onOpenTimerRootConfig,
            )
            if (state.cpuPairLabels.isNotEmpty()) {
                val customPair = state.customCpuPair
                val customSummary = customPair?.let {
                    stringResource(
                        R.string.cpu_pair_custom,
                        "${it.primary}, ${it.consumer}",
                    )
                }
                OverlaySpinnerPreference(
                    title = stringResource(R.string.cpu_pair_label),
                    items = state.cpuPairLabels.map { DropdownItem(icon = null, title = it) },
                    selectedIndex = if (customPair == null) state.cpuPairIndex else -1,
                    summary = customSummary,
                    showValue = customPair == null,
                    onSelectedIndexChange = actions::onCpuPairSelected,
                )
            }
            SwitchPreference(
                checked = state.safeModeEnabled,
                onCheckedChange = actions::onSafeModeChanged,
                title = stringResource(R.string.safe_mode_label),
                summary = stringResource(R.string.safe_mode_summary),
            )
            SwitchPreference(
                checked = state.launchManagerOnSuccess,
                onCheckedChange = actions::onSetLaunchManagerOnSuccess,
                title = stringResource(R.string.launch_manager_label),
                summary = stringResource(R.string.launch_manager_summary),
            )
            /* PROFILE-SUGGEST-01: the profile suggestion seeds the toggle but no
             * longer hides it; an explicit user choice overrides either way. */
            SwitchPreference(
                checked = state.shizukuEnabled,
                onCheckedChange = actions::onShizukuChanged,
                title = stringResource(R.string.shizuku_label),
                summary = stringResource(
                    when {
                        !state.shizukuEnabled -> R.string.shizuku_summary
                        state.shizukuStatus == ShizukuStatus.READY -> R.string.shizuku_status_ready
                        state.shizukuStatus == ShizukuStatus.PERMISSION_REQUIRED ->
                            R.string.shizuku_status_permission_required

                        state.shizukuStatus == ShizukuStatus.NOT_RUNNING ->
                            R.string.shizuku_status_not_running

                        else -> R.string.shizuku_status_checking
                    },
                ),
            )
        }
        Card(modifier = modifier.padding(top = 12.dp)) {
            ArrowPreference(
                title = stringResource(R.string.advanced_settings),
                summary = stringResource(R.string.advanced_settings_summary),
                onClick = actions::onOpenAdvanced,
            )
        }
    }
}

@Composable
private fun ActivationStatusCard(
    supported: Boolean,
    profileAvailable: Boolean,
    profileValid: Boolean,
    shizukuEnabled: Boolean,
    shizukuStatus: ShizukuStatus,
    timerRootChain: Boolean = false,
    /** The profile itself needs Shizuku; without the toggle the escalation
     * cannot reach uid 0 and the card must not read as ready. */
    recommendShizuku: Boolean = false,
    onParametersClick: () -> Unit,
    onShizukuClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    /* 98260 always escalates through Shizuku as the shell user (uid 2000;
     * tracefs access), so its readiness cannot depend on the GhostLock
     * chain's "use Shizuku" toggle -- only on a READY Shizuku. */
    val shizukuRunning = shizukuStatus == ShizukuStatus.READY
    val accessReady = if (timerRootChain) {
        shizukuRunning
    } else {
        !shizukuEnabled || shizukuRunning
    }
    val shizukuGate = !timerRootChain && recommendShizuku && !shizukuEnabled
    val ready = supported && profileAvailable && profileValid && accessReady && !shizukuGate
    val missing = !supported || !profileAvailable
    val (backgroundColor, title, icon) = when {
        ready -> Triple(
            when {
                MiuixTheme.isDynamicColor -> MiuixTheme.colorScheme.secondaryContainer
                isSystemInDarkTheme() -> Color(0xFF1A3825)
                else -> Color(0xFFDFFAE4)
            },
            if (timerRootChain) R.string.timerroot_status_ready_title else R.string.kernel_supported,
            Icons.Rounded.CheckCircleOutline,
        )

        missing -> Triple(
            MiuixTheme.colorScheme.errorContainer,
            when {
                timerRootChain -> R.string.timerroot_status_missing_title
                !supported -> R.string.kernel_unsupported
                else -> R.string.kernel_profile_required
            },
            Icons.Rounded.RemoveCircleOutline,
        )

        /* 98260 without a READY Shizuku: the chain cannot run at all, so
         * the card must say "Shizuku not ready" instead of reading ready.
         * Staging problems (missing) still win -- a misconfigured chain is
         * the deeper problem. */
        timerRootChain && !shizukuRunning -> Triple(
            MiuixTheme.colorScheme.errorContainer,
            R.string.timerroot_status_shizuku_title,
            Icons.Rounded.ErrorOutline,
        )

        shizukuGate -> Triple(
            MiuixTheme.colorScheme.errorContainer,
            R.string.shizuku_status_unauthorized,
            Icons.Rounded.ErrorOutline,
        )

        else -> Triple(
            when {
                MiuixTheme.isDynamicColor -> MiuixTheme.colorScheme.tertiaryContainer
                isSystemInDarkTheme() -> Color(0xFF3E2F1B)
                else -> Color(0xFFFFF0DB)
            },
            if (!profileValid) R.string.kernel_profile_invalid else R.string.shizuku_label,
            Icons.Rounded.ErrorOutline,
        )
    }
    val summary = when {
        /* TimerRoot chain: the two staging states have their own actionable
         * texts; Shizuku is mandatory for 98260 and its absence is the
         * dedicated "needs the shell user" summary. */
        timerRootChain && !supported -> R.string.timerroot_config_missing_binary
        timerRootChain && !profileAvailable -> R.string.timerroot_config_no_syms
        timerRootChain && !accessReady -> R.string.timerroot_status_shizuku_summary

        timerRootChain -> R.string.timerroot_config_ready
        shizukuGate -> R.string.shizuku_required_summary
        ready && shizukuEnabled -> R.string.kernel_profile_ready_shizuku
        ready -> R.string.kernel_profile_ready
        !supported -> R.string.kernel_unsupported_summary
        !profileAvailable -> R.string.kernel_profile_required_summary
        !profileValid -> R.string.kernel_profile_invalid_summary
        shizukuStatus == ShizukuStatus.PERMISSION_REQUIRED ->
            R.string.shizuku_status_permission_required

        else -> R.string.shizuku_status_not_running
    }
    val action = if ((supported && profileAvailable && profileValid && !accessReady) || shizukuGate) {
        onShizukuClick
    } else {
        onParametersClick
    }
    Card(
        modifier = modifier,
        colors = CardDefaults.defaultColors(color = backgroundColor),
        onClick = action,
        showIndication = true,
        pressFeedbackType = PressFeedbackType.Tilt,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 110.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (MiuixTheme.isDynamicColor) {
                    when (icon) {
                        Icons.Rounded.CheckCircleOutline -> MiuixTheme.colorScheme.primary.copy(alpha = 0.8f)
                        Icons.Rounded.RemoveCircleOutline ->
                            MiuixTheme.colorScheme.onTertiaryContainer.copy(alpha = 0.8f)

                        else -> MiuixTheme.colorScheme.onErrorContainer.copy(alpha = 0.8f)
                    }
                } else {
                    when (icon) {
                        Icons.Rounded.CheckCircleOutline -> Color(0xFF36D167)
                        Icons.Rounded.RemoveCircleOutline -> Color(0xFFF5A623)
                        else -> Color(0xFFF72727)
                    }
                },
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .offset(x = 27.dp, y = 31.dp)
                    .size(110.dp),
            )
            Column(
                modifier = Modifier.padding(start = 16.dp, top = 14.dp, end = 120.dp, bottom = 14.dp),
            ) {
                Text(
                    text = stringResource(title),
                    fontSize = 22.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(modifier = Modifier.height(1.dp))
                Text(
                    text = stringResource(summary),
                    fontSize = 15.sp,
                )
            }
        }
    }
}

@Composable
private fun DeviceInfoCard(
    deviceName: String,
    socName: String,
    kernelRelease: String,
    modifier: Modifier = Modifier,
) {
    Card(
        modifier = modifier,
        insideMargin = PaddingValues(16.dp),
    ) {
        SelectionContainer {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(20.dp),
            ) {
                DeviceInfoItem(
                    title = stringResource(R.string.device_label),
                    value = deviceName,
                )
                DeviceInfoItem(
                    title = stringResource(R.string.soc_label),
                    value = socName,
                )
                DeviceInfoItem(
                    title = stringResource(R.string.kernel_label),
                    value = kernelRelease,
                )
            }
        }
    }
}

@Composable
private fun DeviceInfoItem(
    title: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier) {
        Text(
            text = title,
            fontSize = 18.sp,
            fontWeight = FontWeight.Medium,
            color = MiuixTheme.colorScheme.onSurface,
        )
        Text(
            text = value,
            modifier = Modifier.padding(top = 2.dp),
            fontSize = 14.sp,
            color = MiuixTheme.colorScheme.onSurface.copy(alpha = 0.68f),
        )
    }
}

/* profile-ui: resolved execution view with auto-saved sparse overrides. */
@Composable
internal fun ExecutionEditor(
    state: GhostlockUiState,
    actions: GhostlockActions,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        for (field in state.executionFields) {
            val text = state.executionEditing[field.path] ?: field.value.toString()
            val invalid = isFieldInputInvalid(text) || field.path in state.profileInvalidPaths
            TextField(
                value = text,
                onValueChange = { value -> actions.onExecutionFieldChanged(field.path, value) },
                label = fieldLabel(field.path, field.path.substringAfterLast('.')),
                colors = when {
                    invalid ->
                        TextFieldDefaults.textFieldColors(labelColor = FieldErrorHighlight)

                    field.overridden ->
                        TextFieldDefaults.textFieldColors(labelColor = OverrideHighlight)

                    else -> TextFieldDefaults.textFieldColors()
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
        }
    }
}

internal val OverrideHighlight = Color(0xFFF5A623)

/** Red marks an unfilled or non-numeric field in the parameter editors. */
internal val FieldErrorHighlight = Color(0xFFE53935)

internal fun isFieldInputInvalid(text: String): Boolean = text.trim().toLongOrNull() == null

@Composable
private fun RunButton(
    running: Boolean,
    supported: Boolean,
    profileValid: Boolean,
    labelRes: Int,
    onClick: () -> Unit,
    onBlockedClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(modifier = modifier) {
        TextButton(
            text = stringResource(if (running) R.string.action_running else labelRes),
            enabled = supported && profileValid && !running,
            colors = ButtonDefaults.textButtonColorsPrimary(),
            onClick = onClick,
            modifier = Modifier.fillMaxWidth(),
        )
        /* A disabled TextButton consumes no pointer input, so this overlay
         * explains why the run is blocked. */
        if (!running && (!supported || !profileValid)) {
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .clickable { onBlockedClick() },
            )
        }
    }
}

@Composable
private fun LogPanel(
    lines: List<GhostlockLogLine>,
    modifier: Modifier = Modifier,
) {
    val listState = rememberLazyListState()
    LaunchedEffect(lines.size) {
        if (lines.isNotEmpty()) listState.scrollToItem(lines.lastIndex)
    }
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(Color(0xFF0B1220))
            .padding(12.dp),
    ) {
        SelectionContainer {
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .padding(top = 8.dp),
            ) {
                items(lines) { line ->
                    Text(
                        text = line.text.trimEnd('\r', '\n'),
                        color = lineColor(line.color),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        lineHeight = 16.sp,
                    )
                }
            }
        }
    }
}

private fun lineColor(color: Int): Color = when (color) {
    0xFFFF6B6B.toInt() -> Color(0xFFFF6B6B)
    0xFF5FD68A.toInt() -> Color(0xFF5FD68A)
    0xFFFFC94D.toInt() -> Color(0xFFFFC94D)
    0xFF60A5FA.toInt() -> Color(0xFF60A5FA)
    0xFF7DD3FC.toInt() -> Color(0xFF7DD3FC)
    else -> Color(0xFFD1D5DB)
}

/* ---- libksud.so manual selection -----------------------------------------
 *
 * Lists every executable .so entry under lib/arm64-v8a of the manager APK,
 * first (the daemon dwarfs the glue libraries). The entry our content
 * signature identified is badged so the auto behaviour stays visible; the
 * user's explicit pick overrides both the name-based and the content-probe
 * resolution. Interaction model follows the reference TimerRoot manager
 * picker (size + "recommended" hint), merged with our own detection marker.
 */
@Composable
private fun KsudLibraryPickerSheet(
    state: GhostlockUiState,
    actions: GhostlockActions,
) {
    OverlayBottomSheet(
        show = state.ksudPickerVisible,
        title = stringResource(R.string.ksud_picker_title),
        onDismissRequest = actions::onCloseKsudLibraryPicker,
        content = {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 480.dp)
                    .navigationBarsPadding()
                    .selectableGroup(),
            ) {
                item {
                    KsudLibraryRow(
                        title = stringResource(R.string.ksud_library_auto),
                        subtitle = stringResource(R.string.ksud_library_auto_summary),
                        sizeLabel = null,
                        badges = emptyList(),
                        selected = state.ksudSelectedEntry == null,
                    ) { actions.onKsudLibrarySelected(null) }
                }
                items(state.ksudEntries, key = { it.zipPath }) { entry ->
                    val badges = buildList {
                        if (entry.detectedKsud) add(stringResource(R.string.ksud_badge_detected))
                        if (entry.sizeBytes >= 4L * 1024 * 1024) {
                            add(stringResource(R.string.ksud_badge_recommended))
                        }
                    }
                    KsudLibraryRow(
                        title = entry.fileName,
                        subtitle = entry.zipPath,
                        sizeLabel = formatKsudSize(entry.sizeBytes),
                        badges = badges,
                        selected = state.ksudSelectedEntry == entry.zipPath,
                    ) { actions.onKsudLibrarySelected(entry.zipPath) }
                }
            }
        },
    )
}

@Composable
private fun KsudLibraryRow(
    title: String,
    subtitle: String?,
    sizeLabel: String?,
    badges: List<String>,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .selectable(
                selected = selected,
                role = Role.RadioButton,
                onClick = onClick,
            )
            .padding(horizontal = 24.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                color = MiuixTheme.colorScheme.onBackground,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    style = MiuixTheme.textStyles.footnote1,
                    color = MiuixTheme.colorScheme.onBackgroundVariant,
                )
            }
            if (badges.isNotEmpty()) {
                Row(
                    modifier = Modifier.padding(top = 2.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    badges.forEach { badge ->
                        Text(
                            text = badge,
                            style = MiuixTheme.textStyles.footnote1,
                            color = MiuixTheme.colorScheme.primary,
                        )
                    }
                }
            }
        }
        if (sizeLabel != null) {
            Text(
                text = sizeLabel,
                style = MiuixTheme.textStyles.footnote1,
                color = MiuixTheme.colorScheme.onBackgroundVariant,
                modifier = Modifier.padding(start = 12.dp),
            )
        }
        if (selected) {
            Icon(
                imageVector = Icons.Rounded.Check,
                contentDescription = null,
                tint = MiuixTheme.colorScheme.primary,
                modifier = Modifier.padding(start = 12.dp),
            )
        }
    }
}

private fun formatKsudSize(bytes: Long): String = when {
    bytes >= 1024 * 1024 -> String.format(java.util.Locale.US, "%.1f MB", bytes / 1048576.0)
    bytes >= 1024 -> "${bytes / 1024} KB"
    else -> "$bytes B"
}

