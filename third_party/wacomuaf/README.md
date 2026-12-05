# third_party/wacomuaf — CVE-2026-99491（JANUS-KSU）vendored core

Source: <https://github.com/ChaYeWuu/prague-CVE-2026-99491>
(JANUS-KSU, Copyright 2026 the JANUS-KSU contributors, **Apache-2.0**,
LICENSE + NOTICE 原文随目录分发)。

Vendor 的内容：

- `exploit-prague-99491.c` + `ksu_symbols.inc`：上游 `src/` 主 exploit
  （prague 6.12.69 偏移写死；cred 走 tracefs kprobe 泄漏，8 枪写原语补
  uid/caps，AVC node flags 补 permissive，KSUD_INSTALL 后 finit_module
  加载 KSU 模块）。**上游 `bin/` 的预编译产物不随本仓分发，一律从源码构建。**
- `LICENSE` / `NOTICE`：上游原文（Apache-2.0 的 NOTICE 条款随分发保留）。

## 本仓差异（vendored patch）

**`KSU_LATELOAD_CMD`（libksud.so 路线）**：`main()` 新增
`load_kernelsu_via_lateload()`（紧跟 `kernelsu_module_loaded()` 之后）；
`KSU_LOAD` 阶段优先检查该环境变量——设置时跳过 `finit_module`，改为以
root 身份 `system()` 执行 App 暂存的交接脚本（`ksud late-load --kmi ...`，
与 TimerRoot/43499 链同一通道，ksud 二进制内嵌与其构建配对的 kernelsu
模块），并以 `/proc/modules` 里出现 `kernelsu` 为成功判据；未设置时行为
与上游完全一致（finit_module 用户导入的 .ko）。其余源码无改动。上游
运行时契约已满足本 App 需要的全部注入点：

- `KSU_MODULE`：KSU 内核模块镜像路径（App 指向用户导入的 `.ko`）；
- `KSU_LABEL`：日志里的模块显示名；
- `KSUD_SRC`：ksud 实体来源（App 复用 TimerRoot 链的 stageKsud 产物）。

## App 侧门禁（必须）

本 exploit 的偏移对 prague/yili 的 `6.12.69-android16-6-g586bfab1b9c5-
abogki536749445-4k` 写死，且**没有内置内核串门禁**——在其它内核上运行会
把垃圾地址当 `input_dev` 写，直接 panic。因此 App 侧强制：

- `uname -r` 必须精确命中白名单内核串；
- `ro.product.device` 必须为 `prague` / `yili`；
- 门禁失败时后端入口直接拒绝运行（不提供绕过开关）。

重新执行必须先重启（kmalloc-2k 已被 KSU 占据时 spray 会把垃圾当
input_dev 读）；二进制自身在检测到模块已加载时会拒绝重跑。
