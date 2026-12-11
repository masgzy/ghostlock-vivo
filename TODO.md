# TODO — Ghostlock Vivo

按优先级排序；完成项移到底部归档。

## 高优先

- [ ] **后利用链真机回归**：43499 两模式（完整 = 现有链；仅 permissive = W1
  后立即完成）与 98260 完整模式（fake cred + late-load）。script 模式已按用户
  决策移除（见 README）。
- [ ] **利用路径（fake-cred / pipe-physrw）真机回归**：98260 的 pipe-physrw
  模式（t98260 physrw）：重点观察 `physrw: pipe_buffer=…`/`fill page
  identified`（窗口校验链）、`cred … validated (uid block = 20000 x8)`（改写
  前逐字核对）、poke 'P' 后 `child uid=0`；失败路径应为明确报错并 park（半写
  cred 不可盲目重试）。12-11 轮新增观察点：`[ids] kmem event ids:`（id 文件
  可读性与数值）、`[ids] event states:`（kmalloc=1 即 ksu 交接预武装过）、端局
  armed 判决（`[-] physrw: kmem:kmalloc stays off/unusable` 早失败并指路 fake-cred
  先行；enable 成功路径看 set_event 兜底是否在 PD2352C 生效）；ksu 交接跑过后
  同 boot 的 physrw 二连跑验证 id 过滤防毒化。非默认 ring size（≠16×40=0x280）
  与 mm_page_alloc 记录字段序（本目标实测 pfn 在前）在其他 6.x 构建上的差异需
  重验。
- [ ] **43499 pipe-physrw 研究项**：其写原语只写无读、无 tracefs 管道——
  需先解决管道对象地址预言（候选：kernelsnitch 预测页复用做 pipe_buffer 数组
  宿主 + 喷洒探测归属；或 perf 泄漏 task 后找 fdtable 的间接锚）才有条件实现
  「利用路径」在 43499 的第二个选项。
- [ ] **PD2244（四系，OriginOS 4 / Android 14，内核 4.19.152-perf+）profile**
  ：实测数据源已就绪（用户提供 OTA 链接，boot.img 已验）：init_cred 形状扫描
  +0x2db2eb8（PD2118C +0x2db2f38）；kallsyms 整表剥离（token table 缺失），
  IKCONFIG 在（VA39/MEMCG/SLUB）——建表需走 kallsyms-less 手工推导（RELA/形状
  扫描 + 逐指令反汇编锚点），参照 4.19.152-perf+（PD2118C）的推导记录。
- [ ] **BLOCK OTA（旧式 .dat 全量包）解析真机验证**：远程 A 型包（无 payload.bin、
  boot.img 直条目 + firmware-update/xbl_config.elf + uefi_sec.mbn）走
  extractBlockPackage：确认 Deflate 流式解压正确、无 vendor_boot 提示、
  ic-syms/profile 偏移解析与 A/B 包一致；旧包 vr.ko 偏移不可解析（vendor.new.dat
  分卷过大），运行时 vr 探测兜底。
- [ ] **4.x 新数据源：K40（oplus 4.19.157-perf-g9607d8651312）**——
  yijiacloud/ghostlock-cve-2026-43499-4.19-k40（Apache-2.0）的 target.h 提供
  全量 RELA 验证偏移（slide 链 LOGGERS_0_1/RANDOM_BOOT_ID_DATA/task_struct 13 锚
  点/kmalloc 三缓存/cred->security 直写），可转换为我们的 HOCON profile；唯一
  缺口是 **init_cred**（上游链用 cred 覆写不消费 init_cred 指针，表里没有）：
  需要该构建 boot.img 做形状扫描（usage=4 + 八零 ID + cap=0x3fffffffff）后
  方可内置。同时注意其 `PSELECT_WAITER_WORD_SHIFT=1` 是 [D] 未验证值，与我们
  4.19.152 实测的 `waiter_shift=0` 冲突——4.19 家族该值需每表实测，不可继承。
- [ ] **PD2156（vivo Y76s）4.14 profile 阻塞项**：barmxds6ch/ghostlock-pd2156 的
  target.h 为 GENERATED DRAFT，需补齐五个 slide 泄漏偏移（SLIDE_LOGGERS_0_1 /
  SLIDE_NFULNL_LOGGER / SLIDE_RANDOM_BOOT_ID_DATA / SLIDE_SYSCTL_BOOTID / 
  SLIDE_ROOT_TASK_GROUP，均为 TODO=0xDEAD0000）——__rela_dyn + 反汇编推导后才能
  建表；waiter_shift=6（OPPO schema 语义）与本引擎 pselect_waiter_shift 的映射
  也需按 4.14 fd_set 布局重新核对。xiaobright/ghostlock-hlk-al00（4.14.116 成功）
  为独立引擎，仅可作机制参考（slide=rt−fair_sched_class 低 32 位、init_cred 写
  后 leaf-zero 恢复副作用修复），不能产出本引擎锚点。
- [ ] **98260 真机回归**（Shizuku 链全流程）：内置 6.1.145 表 + 用户导入表两条路径都跑一遍，确认
  `[+] fake chain complete` 判定、APatch/FolkPatch 管理器交接（`stageKsud` 新路径）与
  Shizuku 未就绪置灰按钮的表现。12-11 轮补：非官方管理器（SukiSU Nova 等）上引擎兜底
  stage 脚本的 ksud 发现走 IC_KSU_PKG（日志 `[ksu] flow=ghostlock-init` +
  `ksud=…`），观察交接日志首行包名是否随管理器走。11-28 第二轮真机（16.2.17.0）已确认：泄漏窗口
  修复生效（hello 到达、exec 分配入窗），直方图给出根因——表 `off.cred_req=0xb0`（BTF
  sizeof）而运行时 cred 是 `0xb8/0xc0 x2`（cred_jar SLAB 合并后报合并 cache 的
  object_size）；已加运行时签名自愈（唯一 count==2 cred 对自动采用 + 原地重扫）。下一轮
  真机关注：`[cred] adopting runtime signature req=0xb8` 是否出现、R 是否拿到、后续
  selinux/fake_cred plant 阶段 `calibrate_base` 的对齐偏好是否每轮都给出
  `0xffffff7f80000000`。
- [ ] **cred_req 无法静态预知**：`off.cred_req` 来自 BTF `sizeof(struct cred)`，但
  SLAB 合并使运行时 bytes_req 可能不同（目标真机：0xb0 → 0xb8）。运行时自愈已兜底；
  如上游/社区发现更多机型样本，考虑把 cred 尺寸区间发现也反馈进表（`off.cred_req_hint`）
  或在文档标注该字段「尽力而为」。
- [ ] **TimerRoot 链 `[site] ... differs from profile` 后的表校验**：运行时探测到的
  do_timer_create 调用点（如目标真机 16.2.17.0 的 `0x1a2c34`）与编译 profile 不同属正常，
  但当前几何块不携带 `off.timer_site_low21`/`off.copy_process_low21`，无法在运行前把
  "表与内核是否同源"校验到调用点级别；可让 Rust 提取器（`tools/extract_rs/src/derive.rs`
  已有 disasm 能力）把两值写进表并在 `info` 预检时对比告警。
- [ ] **Ghostlock 链真机回归**（CVE-2026-43499）：W1→W2→W3 全链 + KSU/APatch late-load，
  重点验证 W3 每轮 slab 清理与 leaf 探测 6 次改动的成功率变化（vivo/iQOO 设备）。
  11-28 日志里 Ghostlock 解析段 `pselect_waiter_shift derivation failed: ... -216`
  走了 family 默认值（`pselect_waiter_shift=1`），需在真机上确认该默认值对目标机成立。
- [ ] **CI 观察一轮**：APatch 移植改动较大（原生 + Kotlin），等 Actions 全绿后发 pre-release。
- [ ] **REPLACE_XZ 流式化**：`XzDecoder` 目前整输入整输出驻留（768 MiB 输入上限 + 全量
  解压缓冲），大分区（非 vivo 的 vendor_boot/system 逐块 XZ）有 OOM 风险。改用
  commons-compress `XZCompressorInputStream` 流式路径可同时删掉 `XZ_INPUT_LIMIT` 特判。
  （vivo 全量包实际用 ZSTD，故不阻塞。）

## 中优先

- [ ] **归档表删除入口**：98260「已保存的表」只能追加不能删除，长期使用会无限增长；
  需要列表项长按删除 + 确认弹窗。
- [ ] **`/data/local/tmp/ksud` 固定名收窄**：shell 侧 `stageKsud` 把守护进程写到固定路径，
  并发运行或上次残留可能串台；改为 `ghostlock-ksud-<pid>` 临时名 + 运行后清理
  （注意 root 子进程的可见性约束）。
- [ ] **`importTimerRootTable` / `stageTimerRootTable` 并发保护**：两者都用
  `ic-syms.txt.partial` 固定名，导入与指定加载同时进行会互相覆盖；改唯一临时名。
- [ ] **seccomp 探针误判反馈**：W3 探针把 EPERM/ENOSYS 视为过滤未清除，但 vivo LSM 也可能
  直接回 EPERM；把探针 errno 分类打进日志（区分 RET_ERRNO 与真实内核拒绝），便于
  profile 调参。
- [ ] **profile 携带 W3 每轮清理开关**：新加的每轮 slab 清理对部分机型可能反而降低复用
  命中率（如 slab 已被 prebuilt 占住）；观察真机数据，必要时加 profile 开关。
- [ ] **上游持续同步**：上游已改名 LSPrivilege 并继续加 profile/修复；定期
  `git fetch upstream`，跳过 rename 提交（75bb6b3 类），其余 cherry-pick。

## 低优先

- [ ] **fixture 生成器脚本化**：`remote-main-6x-offsets.json` 目前靠手写脚本从 conf 生成
  （本次补 AQUOS/A78 时用的是一次性脚本）；落成 `tools/gen_legacy_fixture.py` 固化。
- [ ] **Telegram 发布脚本文案**：`post_telegram.sh` 里 APK 描述仍写 "GhostLock"，与新
  应用名 Ghostlock Vivo 统一。
- [ ] **98260 配置页与 GhostLock 配置页的布局统一**：两页间距/分组仍有细微差异。
- [ ] **AR/ES/pt-BR 上游翻译回迁**：上游新增了三语翻译（fork 点之前），ForkPatch/
  Ghostlock Vivo 专属字符串需要补翻。

## 已完成（归档）

- [x] 2026-11-28 真机日志回归：98260 cred 泄漏窗口改等 hello、重复绑定/残留运行标记/t98260
      原子 stage、vendor_boot.img 自拷贝误删、ksud late-load 参数与管理器拉起交回 App
- [x] 2026-11-27 上游同步（victim 3s 超时、APatch 支持、4 组 profile），ForkPatch 零适配确认
- [x] 2026-11-27 包名 `io.github.masgzy.ghostlock.vivo` + 应用名 Ghostlock Vivo
- [x] 2026-11-27 98260 无 Shizuku 置灰 + TimerRoot ksud 解析覆盖 APatch/FolkPatch
- [x] 2026-11-27 W3 每轮 slab 清理 + leaf 探测 6 次 + 范围读取重试
- [x] 2026-11-22 ZSTD vendored 修补、98260 假成功、CI 全绿（b2532ab）
