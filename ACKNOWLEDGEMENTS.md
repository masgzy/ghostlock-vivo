# ACKNOWLEDGEMENTS — 第三方引用与致谢登记

README「来源与许可证」一节之外，后续新增的第三方仓库引用在此单独登记。

规则：**用哪个写哪个，没用到的不写**；每条注明许可证与在本项目中的实际用途。
（既有致谢仍在 [README.md](README.md) 的「来源与许可证」一节。）

## 2026-12-05

### [Linkenpro/ghostlock-pd2118c-4.19.152](https://github.com/Linkenpro/ghostlock-pd2118c-4.19.152)（Apache-2.0）

- 用途：iQOO Neo5 活力版（PD2118C）`4.19.152-perf+` 内置 profile 的偏移交叉验证
  源之一。其 `docs/05-offsets.md` 的 4.19 偏移表（init_task 经 init_thread_union
  锚点推导——vivo 自 2021-10 起从 kallsyms 剥离 init_task 符号、init_cred 按
  usage=4 + 八个零 ID + cap 位图形状特征扫描、cred/comm/tasks 结构偏移）与本仓
  逐指令反汇编互证。
- 引用位置：`app/src/main/assets/kernel_profiles/4.19.152-perf+.conf`

### [stellaqwq/ghostlock-root5-pd2118c](https://github.com/stellaqwq/ghostlock-root5-pd2118c)（AGPL-3.0-only）

- 用途：同上 profile 的偏移交叉验证源之二（init_cred 形状与 cred/comm/tasks 等
  结构偏移两仓独立推导结果一致）。
- 引用位置：`app/src/main/assets/kernel_profiles/4.19.152-perf+.conf`
- 许可说明：仅引用事实性偏移数据做交叉验证，未复制其代码；如后续引入其代码，
  将按 AGPL-3.0 §13 提供对应完整源码。

## 2026-12-06

### [ChaYeWuu/prague-CVE-2026-99491](https://github.com/ChaYeWuu/prague-CVE-2026-99491)（JANUS-KSU，Apache-2.0）

- 用途：**CVE-2026-99491 后端内核 vendored**（`third_party/wacomuaf`）——wacom HID
  兄弟设备 `touch_input` UAF 全链（uhid 伪造设备对 → 悬垂指针 → 堆顶替 →
  固定 8 字节写原语 → cred 覆写 → AVC 补丁 → finit_module 加载 KSU），
  以应用内第四条漏洞利用链（WacomUAF）运行。上游 NOTICE 原文随目录分发。
- 源码改动：无（`KSU_MODULE` / `KSU_LABEL` / `KSUD_SRC` 环境变量注入点上游已内置）。
- 上游衍生链（见其 NOTICE）：NebuSec/CyberMeowfia 与 ChaYeWuu/prague-CVE-2026-98260-OS4.0
  （均 Apache-2.0）、ChaYeWuu/XRING-CVE-2026-99491（Apache-2.0）。

### [ChaYeWuu/prague-CVE-2026-64560-OS4.0](https://github.com/ChaYeWuu/prague-CVE-2026-64560-OS4.0)（Prague-KSU，Apache-2.0）

- 用途：**CVE-2026-64560 后端内核 vendored**（`third_party/prague64560`）——
  posix-cpu-timers 非 leader `exec()` 竞态 UAF 全链（受控写 → KASLR 泄漏 →
  伪造 miscdevice 任意读写 → pipe 物理页重定向 → cred 覆写 → finit_module
  加载 KSU），以应用内第五条漏洞利用链（Prague64560）运行。其 `--preflight`
  模式（无竞态、无内核写）同时被调试模式用作探测命令。上游 NOTICE 原文随目录分发。
- 源码改动（vendored patch，已在目录 README 标注）：`KSU_MODULE_PATH` 由宏改为
  `KSU_MODULE` 环境变量可覆盖的静态指针，使 App 能指向用户导入的 `.ko`；其余
  与上游一致。
- 上游衍生链（见其 NOTICE）：NebuSec/CyberMeowfia 官方 PoC（Apache-2.0）。
- 许可说明：两仓均为 Apache-2.0，含 NOTICE 与归属条款原文一并分发；上游
  `bin/`、`payload/` 的预编译产物（含 KSU 内核模块）**不**随本仓分发——
  `.ko` 由用户按所用管理器自行导入。

