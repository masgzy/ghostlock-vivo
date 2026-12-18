# GhostLock-vivo

[English](README_EN.md) | **中文**

![Build](https://shields.io/github/actions/workflow/status/masgzy/ghostlock-vivo/build.yml?branch=main&label=CI)
![License](https://shields.io/github/license/masgzy/ghostlock-vivo)
![Release](https://shields.io/github/v/tag/masgzy/ghostlock-vivo?label=release&sort=semver)
![API](https://shields.io/badge/Android%2012%2B-arm64%20v8a-green)
![Kernel](https://shields.io/badge/CVE--2026--43499%20%7C%2098260-2%20backends-blue)

GhostLock 的 vivo 适配 fork：在支持的 Android 内核上获取临时 root 并加载 KernelSU 系管理器，含 **vr.ko 反检测中和**、**vendor_boot vr.ko 偏移探测**、**TimerRoot（CVE-2026-98260）外部利用链**与**按链可选的后利用链**（完整 KSU late-load / 临时 root 脚本 / 仅 permissive）。

> [!WARNING]
> 内核利用工具。仅可在你拥有的设备上使用；操作失败可能导致内核崩溃或数据丢失。重启是唯一的干净回退方式。

> [!IMPORTANT]
> 风险提示：本临时提权工具仅供合法学习、自有设备调试使用。使用前请确认你拥有设备使用权，提前备份数据。提权可能造成系统异常、数据丢失、失去官方保修、安全风险。工具不保证兼容所有设备、一定提权成功。使用即代表你知晓全部风险，所有后果由使用者自行承担；作者不承担任何法律与设备损害责任。捐赠自愿，不提供任何担保。

> [!CAUTION]
> **签名密钥更换（v1.3+sig 起）**：此前版本使用的共享签名密钥存在泄露风险；目前没有已知的实际泄露事件。Android 不允许不同签名证书的 APK 覆盖安装。升级前请备份需要保留的数据，卸载旧版后再安装新 APK。若不想卸载，可在兼容设备上尝试 [LSPosed CorePatch N](https://github.com/LSPosed/CorePatch/releases) 的签名校验补丁；需要相应系统支持，项目未保证所有设备都可用。

## 功能特性

- **两条漏洞利用链**（主界面「漏洞利用链」可选）：
  - **Ghostlock（CVE-2026-43499）**——原生 PI-futex 竞争管线（W1/W2/W3 → root child → KernelSU late-load）；
  - **TimerRoot（CVE-2026-98260）**——POSIX CPU timer UAF 链，经 Shizuku 以 shell 域运行 `t98260` 二进制，并完成 ksud 交接（基于 [kzktor/ic-timer-lpe](https://github.com/kzktor/ic-timer-lpe)，GPL-3.0）。
- **后利用链（拿到内核原语之后的变现路径，按链独立保存，默认 = 应用原有链）**：
  - **完整**——permissive + cred 替换 + seccomp 清除（43499）+ `ksud late-load`，管理器接管（原有默认）；
  - **仅 permissive（43499）**——W1 单发写后立即结束，最小化验证写原语。
  （曾有的第三个选项已按用户决策移除，历史保存的该选项自动回落到「完整」。）
- **利用路径选择（每条漏洞链独立，默认 = 原有路径）**：
  - **fake-cred（原路径）**——98260 植入全能力伪造 cred 并改写 `task->cred` 指针；43499 换 `init_cred` 指针（应用原有链）；
  - **pipe-physrw（仅 98260）**——t98260 `physrw` 模式：tracefs 已泄漏的 pipe_buffer 地址 + 两次任意字写入把进程自己的管道变成物理内存读写窗口，子进程的**真实 cred 原地改写**（不伪造对象、不换指针、不动引用计数）；
- **旧式 BLOCK OTA 全量包解析**：除 payload.bin（A/B 包）外，现支持 recovery `.dat` 布局的旧全量包（`boot.img` 直条目 + `firmware-update/xbl_config.elf` / `uefi_sec.mbn`），HTTP Range 流式提取，无需整包下载（已对 PD2244 四系 7.77 GB 真实全量包全链路实测）。
- **vr.ko 反 root 检测中和**（vivo 设备）：
  - W1c 全局解除 `__tracepoint_sys_exit` 探针（boot.img 反汇编推导，kallsyms 缺符号时也能定位）；
  - W2b 每任务标签清除，标签偏移从 `vendor_boot.img` 的 `lib/modules/vr.ko` 实时探测（`--vendor-boot`）。
- **ic-syms 符号表解析**：提取器新增 `--format ic-syms`，从 boot.img / OTA ZIP / URL 生成 t98260 需要的 66 符号表。
- **libksud.so 手动选择**：先用内容签名（`late-load command triggered!`）自动识别，再允许在管理器 APK 的 `lib/arm64-v8a` 库列表中手动指定任意 `.so` 作为 ksud。
- **SukiSU Nova 支持**：随机命名的 `lib<random>.so` 通过内容签名检测；内置 6.1.145（vivo 厂商固件）等配置。

## 使用

### 准备

1. 从 [KernelSU](https://github.com/tiann/KernelSU)、[SukiSU Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra)、[SukiSU Nova](https://github.com/SukiSU-Nova/SukiSU-Nova)、[BakaSU/ReSukiSU](https://github.com/Baka-SU/BakaSU) 或 [KowSU](https://github.com/KOWX712/KernelSU) 下载并安装管理器 APK。
2. 安装 GhostLock APK 并打开。
3. 需要时在 **设置 → Shizuku** 开启并通过 ADB / 无线调试启动 Shizuku。

### Ghostlock 链（CVE-2026-43499）

确认内核受支持后点击 **执行**。内核必须精确匹配 `uname -r`，请在[支持设备列表](docs/kernel_profiles/SUPPORTED_DEVICES_ZH.md)中核对。

### TimerRoot 链（CVE-2026-98260）

APK 自带 **配置驱动的 `libtimerroot.so`**（CI 从 `third_party/timerroot` 构建，内核相关数字全部来自下述配置表），不再需要手工放置二进制；也可在配置页导入预编译二进制覆盖。

1. 漏洞利用链选择 **TimerRoot**（或先配置好再切换）：
   - **98260 配置**（主页“TimerRoot 配置”进入，高级选项中“参数配置”下方也有入口）：
     - **解析全量包 / boot.img / payload.bin / OTA 链接**——与 Ghostlock 同源的解析管线，从内核 kallsyms + BTF 生成**扩展 ic-syms 表**（符号 + `off.*` 几何参数）；
     - **导入配置**——导入现成的扩展表（与 Ghostlock 导入 profile 同体验），或**导出**到下载分享；
     - **导入二进制**——可选的预编译 t98260 覆盖内置库。
   - 内置库 + 几何完整的表即可在表对应内核上**表驱动运行**；几何不完整时仅内置 profile 覆盖的内核可运行。
2. 确保 Shizuku 已启动（该链必须运行在 shell 域读取 tracefs）。
3. 点击 **执行**。成功后 KernelSU 模块加载并拉起管理器。

扩展 ic-syms 表格式见[TimerRoot 配置说明](docs/timerroot-config.md)。

### 后利用链（每条漏洞链独立选择）

主界面「后利用链」下拉（默认 = 应用原有链，按链单独保存）：

- **完整**——原链：permissive + cred 替换 + seccomp 清除（43499）+ `ksud late-load`，
  已安装的 KernelSU 系管理器接管；
- **仅 permissive（仅 43499）**——W1 一发写后立即结束（`getenforce` 变
  `Permissive`），验证写原语的最小路径。

> 曾有的第三个后利用链模式已按用户决策移除（功能收敛）；历史保存的该选项
> 自动回落到「完整」。

> 曾经内置的 WacomUAF（CVE-2026-99491）/ Prague64560（CVE-2026-64560）vendored
> 后端因偏移写死单一内核构建、无法通用化，已按用户决策移除。

### 配置文件说明

- **Ghostlock 链**使用 HOCON kernel profile（导入 / 解析 / 编辑 / 导出，见[适配指南](docs/kernel_profiles/README_ZH.md)）；
- **TimerRoot 链**使用扩展 ic-syms 表（符号 + 几何参数，同样支持导入 / 解析 / 导出），两者界面按链切换、互不干扰。
- 联发科镜像地址提取见[联发科指南](docs/kernel_profiles/MEDIATEK_ZH.md)。

## 命令行工具

<details>
<summary>导出 profile 并运行原生程序</summary>

需要 Android NDK、`make`、Gradle 和 ADB。

```sh
make -C src ghostlock
./gradlew exportKernelProfiles
adb push build/native/ghostlock /data/local/tmp/ghostlock
adb push "build/kernel-profiles/<release>.bin" /data/local/tmp/profile.bin
adb shell chmod 755 /data/local/tmp/ghostlock
adb shell /data/local/tmp/ghostlock --load-prebuilt-profile /data/local/tmp/profile.bin
```

</details>

<details>
<summary>编译并运行偏移提取器</summary>

需要 Rust。支持 boot 镜像、完整 OTA ZIP 或 HTTP(S) 链接；`--vendor-boot` 附带 vr.ko 探测。

```sh
(cd tools/extract_rs && cargo build --release)
# Ghostlock HOCON profile
build/extract/release/ghostlock-extract boot.img --xbl-config xbl_config.img --format conf --out profile.conf
# 附带 vendor_boot 的 vr.ko 标签偏移（写入 offset.vr_tag_a / vr_tag_b）
build/extract/release/ghostlock-extract boot.img --vendor-boot vendor_boot.img --format conf --out profile.conf
# TimerRoot ic-syms 符号表（符号 + BTF 几何参数）
build/extract/release/ghostlock-extract OTA.zip --format ic-syms --out ic-syms.txt
```

</details>

<details>
<summary>编译 TimerRoot 核心（内置库 / 独立使用）</summary>

```sh
# 需要 Android NDK；产物为静态 PIE 可执行文件
sh third_party/timerroot/build.sh /tmp/t98260 pd2571
# 打包为 APK 内置库（名字即差异，安装器按 lib*.so 提取）
sh third_party/timerroot/build.sh app/src/main/jniLibs/arm64-v8a/libtimerroot.so pd2571
# 宿主测试（几何参数解析器）
cc -Wall -Wextra -Ithird_party/timerroot -DIC_SYMS_HAVE_ZLIB \\
  third_party/timerroot/tests/geo_test.c third_party/timerroot/ic_syms.c -lz -o geo_test
./geo_test third_party/timerroot/tests/ic-syms-geo.txt
```

</details>

## 构建

```sh
./gradlew :app:assembleDebug      # App(自动构建内置 libtimerroot.so)
(cd tools/extract_rs && cargo test --release)
./gradlew :app:testDebugUnitTest  # 单元测试(CI 同步执行)
```

CI（GitHub Actions）在每次 push / PR 时构建 APK、三平台提取器并运行全部测试。

## 参考

- [Profile 结构](docs/kernel_profiles/PROFILE_SCHEMA_ZH.md)与[执行默认值](docs/kernel_profiles/defaults_ZH.md)
- [TimerRoot + vr.ko 设计文档](docs/analysis/timerroot-vr-extract-plan.md)、[TimerRoot 配置说明](docs/timerroot-config.md)
- [原生核心](src/core/README_ZH.md)、[新增组件](docs/development/adding-a-component_ZH.md)、[工程规范](docs/development/engineering-standards_ZH.md)

## 贡献

- 新内核适配：按[适配指南](docs/kernel_profiles/README_ZH.md)提交 profile PR（模板见 `app/src/main/assets/kernel_profiles/*-template.conf`）。
- 代码改动遵循[工程规范](docs/development/engineering-standards_ZH.md)：先设计后改动，L 级改动需附 `docs/analysis/` 计划文档。

## 来源与许可证

采用 [GNU GPL v3.0](LICENSE)（因移植 [kzktor/ic-timer-lpe](https://github.com/kzktor/ic-timer-lpe) 的符号表格式与 vr.ko 探测逻辑），基于以下项目：

- [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege)——上游本体（Apache-2.0；原名 YuKongA/ghostlock-app，2025-11 更名并入 LSPosed 组织）
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia)
- [JoinChang/ghostlock-oneplus](https://github.com/JoinChang/ghostlock-oneplus)
- [x-spy/CVE-2026-43499-popsicle](https://github.com/x-spy/CVE-2026-43499-popsicle)
- [kzktor/ic-timer-lpe](https://github.com/kzktor/ic-timer-lpe)（GPL-3.0，酷安 @散花神木）——CVE-2026-98260 利用与 ic-syms 契约
- [woshigenm/CVE-2026-98937](https://github.com/woshigenm/CVE-2026-98937)（MIT）——perf 内核调用栈权限绕过（KASLR 泄漏原语），vendored 于 `third_party/cve98937`（调试模式当前已禁用，代码保留）
- [woshigenm/CVE-2026-98499](https://github.com/woshigenm/CVE-2026-98499)（MIT）——wacom ToolSerial 越界读（KASLR slide + uhid 堆基址泄漏原语），vendored 于 `third_party/cve98499`（调试模式当前已禁用，代码保留）
- 致谢 [woshigenm](https://github.com/woshigenm)——上述两个泄漏原语的原始分析与 PoC 作者
- [xxTurborocketxx/TimerRoot](https://github.com/xxTurborocketxx/TimerRoot)——TimerRoot 前端交互参考
- [hmascs](https://github.com/hmascs)——vivo vr.ko 中和研究（PR #257 vendor_boot 探测）与 [KSuRoot](https://github.com/hmascs/KSuRoot)
- [DONGDERS/Ghostlock-vr](https://github.com/DONGDERS/Ghostlock-vr)——W1c 中和与反汇编推导
- [DONGDERS/DirtyFalg-vr](https://github.com/DONGDERS/DirtyFalg-vr)——vrext 提取器形态参考

第三方组件：[miuix](https://github.com/compose-miuix-ui/miuix)、[Shizuku](https://github.com/RikkaApps/Shizuku)、[Typesafe Config](https://github.com/lightbend/config)、[Apache Commons Compress](https://commons.apache.org/proper/commons-compress/)。

后续新增的第三方引用与致谢单独登记于 [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md)（用哪个写哪个，没用到的不写）。
