# third_party/prague64560 — CVE-2026-64560（Prague-KSU）vendored core

Source: <https://github.com/ChaYeWuu/prague-CVE-2026-64560-OS4.0>
(Prague-KSU, Copyright 2026 the Prague-KSU contributors, **Apache-2.0**;
上游再上游为 NebuSec/CyberMeowfia CVE-2026-64560 PoC，同为 Apache-2.0。
LICENSE + NOTICE 原文随目录分发)。

Vendor 的内容：

- `exploit-prague.c` + `ksu_symbols.inc`：上游 `src/` 主 exploit。
  链路：posix-cpu-timers 非 leader exec UAF → 受控写 → KernelSnitch 式
  KASLR 泄漏（boot_id / cycle_c 直锚）→ 伪造 miscdevice 接管 misc_list →
  任意读写 → pipe 物理页重定向 → cred 覆写 + SELinux permissive →
  finit_module 加载 KSU。**上游 `payload/` 的预编译 libexploit.so 与
  kernelsu-prague.ko 不随本仓分发，一律从源码构建。**
- `LICENSE` / `NOTICE`：上游原文（Apache-2.0 的 NOTICE 条款随分发保留）。

## 本仓差异（vendored patch）

**`KSU_LATELOAD_CMD`（libksud.so 路线）**：新增
`load_kernelsu_via_lateload()`（紧跟 `kernelsu_module_loaded()` 之后）；
stage8 root child 的 `KSU_LOAD` 块优先检查该环境变量——设置时跳过
`load_kernelsu_module()`（finit_module 路径），改为以 root 身份
`system()` 执行 App 暂存的交接脚本（`ksud late-load --kmi ...`，与
TimerRoot/43499 链同一通道，ksud 二进制内嵌与其构建配对的 kernelsu
模块），`shared->ksu_result` 语义不变；未设置时行为与上游完全一致。

`KSU_MODULE_PATH` 由宏改为 `KSU_MODULE` 环境变量可覆盖的静态指针
（与 JANUS-KSU 二进制同一契约），使 App 能指向用户导入的 `.ko`，并在
ENTRY_GATE 后打印 `KSU_MODULE_PATH path=…`。其余源码与上游一致。

## 内置门禁

上游自带 fingerprint 门禁（`TARGET_PROFILE_GATE_FAIL`，仅 frankel-qemu /
blazer / dada / prague 四个 profile 可通过，未识别指纹 exit 2，任何内核
写发生前退出），另有 UHID_GATE（/dev/uhid 可写检查）。App 侧再加
`uname -r` 白名单（6.12.69 prague 内核串）作双保险。`--preflight` 模式
不触发竞态（`race_not_started=1 kernel_writes=0`），被调试模式用作探测。

## 与 GhostLock/TimelineRoot 的关系

同一作者家族（NebuSec → Prague-KSU → JANUS-KSU）；miscdevice 接管 +
SHN_ABS 符号重定位 finit_module 的收尾与 vendored TimerRoot 链一致。
