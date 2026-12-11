# Changelog — Ghostlock Vivo

vivo/iQOO 适配 fork of [YuKongA/ghostlock-app](https://github.com/YuKongA/ghostlock-app)
(上游已移交 [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege)；本 fork 保持
`Ghostlock Vivo` 名称与 `io.github.masgzy.ghostlock.vivo` 包名，不跟随改名)。

## Unreleased

### 2026-12-11 (第十二轮：physrw 端局 enable 三路径 + 事件 id 过滤 + armed 早失败门 + IC_KSU_PKG 交接链)

- **端局 kmem:kmalloc enable 重做**（真机 PD2352C 2026-12-11 日志：enable 写失败，而同一进程同
  uid 的全部 tracing-root 写入均成功——buffer_size_kb 扩容回读 16387、tracing_on、trace 全通）：
  kmem:kmalloc 由单条 enable-file 写改为三路径——逐事件 enable 文件、
  /sys/kernel/tracing/set_event（与 buffer_size_kb 同权限域，写 "kmem:kmalloc" 只追加该事件
  不动其它）、rss_stat enable_event 触发器；写后回读 enable 文件核验（1=verified），失败时逐
  路径报告写返回码与 errno，不再只报裸 "enable failed"。kmalloc_node 在 GKI 6.1 kmem.h 不存在
  （实测上游头：仅有 kmalloc/kfree/kmem_cache_alloc/free 等），保持静默忽略。
- **事件 id 过滤（防预武装毒化）**：set_event 的 enable 生命周期是整个 tracing instance，
  进程退出后依然生效——ksu 交接（root 侧 set_event）跑过一次后 kmem:kmalloc 对本 boot 余下
  时间保持开启，而 shell 域在 events/ 树不可写的构建上连 disable 都会被拒。后果是发现阶段
  （按字节形状扫 kmem_cache_alloc 记录）会混入布局逐字节相同的 kmem:kmalloc 记录：普通
  kmalloc(req 0xb8, alloc 0xc0) 与合并 cred_jar 记录无法区分，直方图会采纳噪声对当 cred
  签名（宿主测试 8 复现：真实对计数被抬到 3，kmalloc-only 的 0x90/0x98 反而成了唯一
  count==2）。修复：启动时读 kmem 事件 id 文件（`[ids] kmem event ids:` 一行，
  不可读时保持历史无过滤行为），全部 kmem_cache_alloc 扫描器（站点检测 / timer 记录 /
  cred 记录 / 子进程尺寸直方图）按 id 过滤；端局 physrw_scan_exact 反向只认
  kmalloc/kmalloc_node 记录（常开 kmem_cache_alloc 事件在窗口内同样有记录，0x280 尺寸的
  cache 分配会假冒 pipe_buffer 数组——宿主测试 9）。
- **physrw_window_armed 早失败门**：enable 后回读状态分类——1=已武装（写入生效或本来就开，
  如 ksu 交接预武装）、0=存在但关着（该 uid 写被拒且无预武装）、-1=不可用（双向都不可及）；
  0/-1 直接早失败并给出行动指引（先跑一次 ksu 假 cred 链，其 root 交接会把事件预武装给同 boot
  的 pipe-physrw），不再布置一个永远不会有数组记录的窗口然后扫出 0 条。
- **enable_events 启动自检**：清掉上次运行死在端局窗口内遗留的 enable，随后一行
  `[ids] event states: kmem_cache_alloc=%d mm_page_alloc=%d kmalloc=%d`（1/0/-1 =
  开/关/不可读）——kmalloc=1 即"root 交接预武装过"，0 则说明该构建常开集本就开、触发器
  写入是 no-op，单行即可判读。
- **IC_KSU_PKG 交接链补全**：App 已通过 IC_KSU_PKG 传入选中的管理器包名（SukiSU Nova 是
  com.sukisu.nova），但引擎内置的兜底 stage 脚本仍硬编码 me.weishu.kernelsu 找 ksud——
  非官方管理器上兜底路径永远 "ksud missing"。脚本改 `PKG=${IC_KSU_PKG:-me.weishu.kernelsu}`，
  两处 execve 的 envp 白名单显式携带 IC_KSU_PKG（execve 整体替换环境，不携带就丢）。
- **park_exit 显式 ring_restore()**：_exit 跳过 atexit，端局失败每次都会把 16 MB/CPU 的
  trace ring 留在内核（成对运行的第二轮回报 orig=16387 即此）。
- **交接脚本驻留判决**：ksud late-load 返回且守护起来后模块行仍晚 ~100ms 才出现（SukiSU
  Nova 异步加载），原先的立即 grep 在完全成功的运行里也报 "not resident"，与同一日志里引擎
  自己的 verified gate 互相矛盾；改为轮询 ≤5 s 再判决，引擎侧 60 s 硬门不变。
- **管理器闪退自动取证**：拉起 6 s 后经 Shizuku shell 域探测进程存活 + 抓取 logcat crash
  缓冲尾部（无特权 app 读不了 logcat，shell 域可以），用户下一次回传的日志自带崩溃栈——当前
  「拉起即闪退」没有栈只能盲猜，SukiSU Nova 同源设备（vivo S60, molanp）的已知症候是
  seccomp 拦截 driver install syscall，需要栈来确认。
- **测试**：cred_discovery_test 扩展三组断言——预武装 kmalloc 记录不毒化发现（7）、id 不可读
  时退化为历史行为且演示毒化模式本身（8）、physrw_scan_exact 只认 kmalloc/kmalloc_node 记录
  （9）。geo_test 不变仍通过；NDK r30 构建 -Wall -Wextra 零告警。

### 2026-12-07 (CI 优化：4 核并行 + 发版去 macOS 排队依赖 + Node 24)

- **4 核利用**：native core 构建 `make -C src ghostlock` → `-j$(nproc)`（约 30 个翻译单元，
  串行→并行约省 2/3 时间）；两步 Gradle 调用（单测 + assembleRelease）合并为一次调用
  ——一次 configuration-cache、一次 Kotlin 编译守护进程启动，测试失败仍在 APK 组装前中止
  （fail-fast 不变）。
- **发版不再等 macOS/Windows extractor**（macOS arm64 runner 排队是发布链路最大不确定
  延迟）：prerelease 只 needs build-apk（APK + 两个 native core + Linux/Android extractor
  首发），macOS/Windows extractor 改为 needs prerelease、构建完用 `gh release upload
  --clobber` 追加资产 + 各自 `.sha256` 伴文件；PR 时两者随 prerelease 一起跳过（跨平台
  编译验证留给 main push）。
- **Node 20 弃用**：softprops/action-gh-release v2 → **v3.0.5**（Node 24 runtime，v3 与
  v2 输入兼容，PR 发版 rerun 覆盖生成 notes 的行为已由上游修好）。
- **上游链接 404 修正**：TimerRoot 前端参考仓库名拼写错误（`xxTurborrocketxx`→
  `xxTurborocketxx`，README 与 App 关于页各一处，点击原为 404）；README 上游本体指向
  更名后的 LSPosed/LSPrivilege。上游动态盘点：victims 3s poll 超时（#993）与 SukiSU Nova
  随机名 ksud 检测（#958）此前已同步；其余为无关机型 profile 与 i18n，本 vivo fork 无需
  跟进。

### 2026-12-07 (第十一轮：pipe-physrw 端局根治 + 98260 仅 permissive + 主界面安静窗口/Shizuku 就绪卡)

- **43499「仅 permissive」连 W1b 一起跳过**（用户真机两次 panic 的根因，用户指认）：此前
  permissive-only 在 W1（SELinux 写）之后仍执行 **W1b multicast scratch repair**——每轮
  repair 都是完整的 heap spray + PI race（panic 暴露面最大的操作），而它存在的唯一意义是
  给 W2/W3 的**后续写**清 scratch 页：仅 permissive 模式根本没有后续写。用户看到
  "SELinux permissive" 输出后链仍在跑、随后 panic 两次，正是 W1b 的 repair 轮次。修复：
  flip 落地即跳过（连 socket quarantine 都不进，sprayed 页随进程 socket 一起释放，内核
  无残留）；顺带修掉"repair 失败把已成功的 flip 误报成整链失败"的问题。App 侧同步：仅
  permissive 完成的 verdict 改报 "chain completed (SELinux permissive; no
  escalation)"，且不再自动拉起 root 管理器（什么都没装，没有可启动的接管方）。
- **pipe-physrw 端局根治**（真机 PD2352C 12-06 11:11 构建——已含第十轮窗口前移——依旧
  `0 records for this pid`，证明窗口顺序不是根因）：pipe_buffer 数组的
  `kcalloc(16×40=0x280)` 走 `__kmalloc()`，记录落在 **`kmem:kmalloc`** 事件里，而
  常开事件集（rss_stat 触发器挂载的）只有 `kmem:kmem_cache_alloc / mm_page_alloc /
  mm_page_free`——数组记录根本不在环里，`physrw_scan_exact` 永远扫出 0 条。修复：
  `physrw_kmalloc_events()` 只在端局窗口内 enable/disable `kmem:kmalloc`（含
  `kmalloc_node`，两者记录布局与 kmem_cache_alloc 逐字节相同，扫描函数不用动）；
  `enable_events()` 顺带清理上次运行崩溃遗留的 enable。事件刻意不进常开集：子进程
  普通 `kmalloc(req 0xb8, alloc 0xc0)` 会与合并 cred_jar 的记录无法区分，毒化下一轮
  cred 发现。
- **98260 后利用链「仅 permissive」补齐**（对齐 43499 语义；用户反馈"都输出 SELinux
  permissive 了还在进行完整的下一步"——98260 此前只有完整一档，native 收到什么都不停）：
  App 经 `IC_POST_CHAIN=permissive` 下传，core 在 SELinux 阶段 + vr de-tag 之后停
  （`[+] post-chain permissive-only: …stopping (no endgame, no handoff)`，退出码 0）。
  vr de-tag 不能跳过：进程（与管道关闭后自动退出的驻留子进程）不能带着 vr.ko 的
  sys_exit 探针退出，de-tag 失败仍 park——这是它与 43499「仅 permissive」的唯一步差。
- **端局失败与链失败分流**（成败判定）：physrw 端局失败时 SELinux + vr de-tag 已
  落地，退出码由 1 改为 **2**（`park_exit(2, …)`），App 对应上报
  `result: SELinux permissive + vr de-tag landed; pipe-physrw endgame failed — safe to
  retry`，不再误报整个链失败；其余失败路径仍为 1。
- **主界面新增安静窗口提示框**（仅当利用链切到 98260；43499 不显示）：与 TimerRoot
  配置页同一个 `TimerRootQuietWindowBanner`，放在就绪卡正下方，开机阶段（冷却/安静
  窗口/已错过）每秒刷新——98260 的成功率跟着开机安静窗口走，就绪卡本身不说何时该跑。
- **98260 就绪卡 Shizuku 门禁**：Shizuku 未运行 / 未授权时，标题从「98260 配置就绪」
  改为 **「Shizuku 未就绪」**，小字 **「98260 需要以 shell 用户运行（通过 adb 启动
  Shizuku 并授权本应用）」**；98260 的就绪与运行按钮不再依赖 Ghostlock 链的"使用
  Shizuku"开关（98260 永远走 shell 域，开关只是 43499 的概念）。staging（缺二进制/
  缺符号表）问题仍然优先展示。

### 2026-12-06 (第十轮：pipe-physrw 端局修复 + 交接脚本 daemon 修正)

- **pipe-physrw 端局 0 记录修复**（真机 PD2352C 实测回放）：
  `run_physrw_endgame` 原在 `pipe(2)` **之后**才 `trace_start()`，而 pipe_buffer
  数组（`kcalloc(16×40=0x280)`）恰恰是在 pipe(2)（`alloc_pipe_info`）里分配的
  ——窗口里只有填充页的 order-0 记录，`physrw_scan_exact` 对本 pid 永远扫出
  0 条，端局按设计拒绝盲写（`[-] physrw: pipe_buffer alloc not unique (0
  records for this pid)`）。修复：`trace_start()` 移到 `pipe(pfd)` 之前
  （失败路径补 `trace_stop()`），数组与填充页双双落入窗口；320/1280/2560
  非 16 缓冲回退保持不变。
- **交接脚本 daemon 修正**：`ksud --daemon` 在所有 KernelSU 系 ksud 上都不存在
  （clap 直接报 unexpected argument；SukiSU 与官方 cli 均无 daemon 子命令）。
  模块已驻留而 daemon 已退出的场景（同一次开机内再次运行）不再跳过
  late-load 去手工拉守护——`late-load` 本身就会 daemonize，且模块已驻留时
  它会跳过 insmod、仍重新注册管理器包并重启守护（late_load.rs 实证）。
  新逻辑：daemon 已在跑则不动；否则重跑 late-load（含 SukiSU-only 参数
  回退），再轮询 ≤3 s 等 daemon 出现。
- **ksu-load.log 跨次累积修复**：交接脚本只追加、App 每次全量转发——
  失败的运行会把之前几轮成功的 `[*] uid=0 …` 交接记录当成本次输出转发
  （本次 physrw 失败日志里的三轮交接即历史轮次）。运行前删除
  ksu-load.log，一轮一志。

### 2026-12-06 (第九轮：后利用链精简 + 移除执行脚本通道 + pipe-physrw 利用路径 + 四系 BLOCK 包实测)

- **后利用链精简为 完整 / 仅 permissive**（用户决策，功能收敛）：旧的第三种
  选项整体移除；历史保存的旧偏好静默迁移回 完整（`postChainFromWire`）；
  native 侧 `--post-chain` 只认 `full|permissive`，两侧 handoff 生成器
  删除。PAYLOAD_CMD / 根脚本（ksud late-load 交接脚本）是应用自生成并
  每次运行重写的文件，保持不变。
- **新增「利用路径」（utilization path）选择器**（区别于后利用链——用户澄清：
  fake-cred / pipe-physrw 指的是**内核写原语变现成 uid 0 的形式**，permissive/
  管理器接管才是后利用链）：主界面「漏洞利用链」下新增「利用路径」下拉，按链
  独立持久化，**默认 = 原有路径（fake-cred）**：
  - **fake-cred（原路径）**：98260 = 植入全能力伪造 cred 并改写 task->cred
    指针；43499 = victim child 换 init_cred 指针（均与应用原有链一致）；
  - **pipe-physrw（仅 98260）**：t98260 新 `physrw` 模式。进程开一条管道并写入
    4095 魔术字节，泄漏阶段已经在跑的 tracefs 直接给出 pipe_buffer 数组 VA
    （本 pid 的 `kmem_cache_alloc(bytes_req=0x280)` 记录）、填充页 pfn
    （order-0 `mm_page_alloc`）与线性映射基址（既有校准投票）；新增 plant
    mode 3（rb_erase 写任意 8 字节值到任意地址）两次字写入把 `pipe_buffer[0]
    .page` 重指向任意 struct page（vmemmap=0xfffffffc00000000，全部目标镜像
    39 位 VA 链接基址推导），管道读=读物理页、合并写（PIPE_BUF_FLAG_CAN_MERGE）
    =写物理页。窗口先对魔术页回读校验、再读子进程**真实 cred** 并逐字核对 uid
    块，最后才原地改写（uid..securebits 清零 + 全套 caps）——不伪造对象、不换
    指针、不动 user_ns/ucounts/group_info/security 引用，子进程可正常退出；
    收尾恢复原页指针使引用计数平衡。缓冲区永不读空（len==0 会 release 并
    put_page 目标页），跨页读写分块。AIDL `runTimerRoot` 增加 `exploitPath`
  参数（t98260 argv `ksu`/`physrw`）。**43499 暂只有原路径**：其写原语只写
  无读且无 tracefs，管道对象没有地址预言，窗口无从瞄准（模型层已注明，待后续
  研究项）。
- **四系（PD2244，OriginOS 4）BLOCK 全量包实测**：对用户提供的确切 OTA 链接
  （7.77 GB，`ota-type=BLOCK`，`extra/for_upgrade_os40.sh`）做全链路验证——
  ZIP64 中央目录（228 条目）→ ZIP64 extra 局部偏移 → local header → Deflate
  流式解压：`boot.img` 100,663,296 字节精确解出，与 `extractBlockPackage`
  的提取路径逐字节等价（识别条件 `boot.img` 直条目 + `firmware-update/
  xbl_config.elf`/`uefi_sec.mbn` 全部在位，本包即第八轮适配所参照的 A 型
  布局）。附带发现：**PD2244 四系内核 = 4.19.152-perf+**，与内置 PD2118C
  profile 同版本号但不同树（init_cred 形状扫描在 +0x2db2eb8，PD2118C 为
  +0x2db2f38，Δ0x80）；该构建的 **kallsyms 整表被剥离**（token table 不存在，
  不同于 PD2118C 的 109714 符号），但 **IKCONFIG 完整保留**（VA_BITS=39、
  MEMCG、SLUB、RANDOMIZE_BASE）——四系包可用作 4.19 profile 交叉数据源，
  建 PD2244 表需走 kallsyms-less 手工推导流程（TODO 已登记）。

### 2026-12-06 (第八轮：移除 99491/64560 后端 + 后利用链选择 + BLOCK OTA + 调试模式禁用)

- **移除 CVE-2026-99491 / CVE-2026-64560 vendored 后端**（用户决策：偏移写死单一
  6.12.69 prague 构建，无法提供通用的偏移解析）：`third_party/wacomuaf`、
  `third_party/prague64560`、`libwacomuaf.so`/`libprague64560.so` 打包任务、
  AIDL `runCveBackend`/`pushCvePayload`/`clearCvePayload`、CVE 后端配置页与全部
  UI/ViewModel/Repository 路径整体删除；`ExploitChain` 收敛为 GHOSTLOCK /
  TIMER_ROOT。致谢与移除说明见 ACKNOWLEDGEMENTS.md。
- **后利用链（post-exploitation chain）选择**——主界面「漏洞利用链」下新增
  「后利用链」下拉，**默认 = 应用原有链**，每条漏洞链独立持久化
  （该轮曾引入的第三个选项已在第九轮移除，此处不再展开）：
  - **完整**：原有链（permissive + cred 替换 + seccomp 清除（43499）+ ksud
    late-load 交接）；
  - **仅 permissive（仅 43499）**：W1 一发写后立即完成（最小写原语验证，
    Genksome ghost-hoock 路线的思路）。
- **旧式 BLOCK OTA 全量包解析**：`OtaPayloadExtractor` 现按 ZIP 中央目录区分包
  型——无 `payload.bin` 条目而存在 `boot.img` 直条目的 recovery `.dat` 布局
  （ota-type=BLOCK，如 PD2244 A 型包）走新 `extractBlockPackage`：
  `boot.img`（Deflate 流式解压）+ `firmware-update/xbl_config.elf` +
  `firmware-update/uefi_sec.mbn`，与 A/B 包同一套 HTTP Range / 本地原地读取
  通道；旧包无 vendor_boot（vr.ko 运行时探测兜底）。
- **调试模式暂时禁用**（用户决策：用处不大）：入口保留（关于页 5 连击），
  屏内显示禁用说明；探测目录、Shizuku 授权开关与两个 vendored 泄漏探测
  （98937/98499）的构建保留，随时可恢复。真机上的 98937/98499 段错误与
  Shizuku 授权显示问题随禁用不再影响用户。
- **vr.ko 绕过开关文案精简**（用户反馈文案过长）。

### 2026-12-06 (第七轮：后端链 ksud late-load 自动 KSU 模块 + 固件预检 + 调试修复)

- **CVE 后端（99491/64560）KSU 模块自动化 — libksud.so 同通道**：
  - 两个 vendored 核心（Apache-2.0）新增最小 vendored 补丁 `KSU_LATELOAD_CMD`
    （`load_kernelsu_via_lateload()`）：设置该环境变量时跳过上游
    `finit_module(KSU_MODULE)` 路径，改为以 root 身份执行 App 暂存的交接脚本
    （`ksud late-load --kmi ... --allow-shell ...`，与 TimerRoot/43499 链完全
    同一通道；ksud 二进制自身内嵌与其构建配对的 kernelsu 模块，因此**无需
    手动导入 .ko**）。未设置时行为与上游逐字节一致。
  - UserService `runCveBackend`：未导入 .ko 且检测到 KernelSU 系管理器
    daemon（`ManagerScanner` 同序解析，APatch apd 无 late-load 除外）时自动
    走 late-load 交接；**导入的 .ko 始终优先**（保持上游 finit_module 路径）。
    交接脚本生成器泛化为 `ksuHandoffScript()`（TimerRoot PAYLOAD_CMD 与
    CVE 后端 KSU_LATELOAD_CMD 共用）。
  - `CveBackendState` 新增 `autoLateLoadAvailable/autoLateLoadManager`
    （App 侧预览），后端配置页载荷卡显示三态：自动（ksud late-load，来自
    某管理器）/ 已导入（覆盖自动）/ 全无（链达 uid 0 但管理器无法接管）。
- **CVE 后端固件预检解析**：后端配置页新增「解析固件（预检）」，支持与
  98260 相同的三种来源——OTA 远程完整包链接 / 本地全量包（OTA zip /
  payload.bin，原地读取不复制）/ boot.img（可附 xbl_config / uefi /
  vendor_boot）。`parseBackendFirmware()` 复用同一 Kotlin OTA 抽取器 +
  原生 ic-syms 抽取器（输出到临时文件，仅取 `# build=` 内核串，不动 98260
  活表与存档）；vendor_boot 仍会暂存（vivo/iQOO vr.ko 载体）。明确说明：
  后端核心偏移编译期写死，固件解析**不能注入偏移**，只能预检内核串是否
  命中 6.12.69 prague 构建（匹配/不匹配通知 + 日志行）。
- **调试模式修复**：
  - Shizuku 授权模式「给了权限仍显示不可用」：探测前自动检查 Shizuku 状态，
    未授权时主动弹授权框（等待最长 ~6s），服务未运行时自动拉起 Shizuku 应用；
    探测路径补齐与主链相同的 3 次 UserService 连接重试；失败原因**写入探测
    输出**（不再清空输出只留 toast）。
  - 探测输出新增「复制输出」按钮（含 `$ 调用行` 一并复制）。
  - 98937/98499 PoC 二进制在应用 uid 下 SIGSEGV（退出码 139）的原因处理：
    运行前写入提示行（perf_event_open 受应用 seccomp 过滤、/dev/uhid 对
    应用不可写，建议 Shizuku shell uid 2000 重跑），退出 139 后追加解释行。
- **文案**：「关闭 vr.ko 绕过」摘要精简为一句话（详情见 README）。

### 2026-12-06 (第六轮：CVE 后端切换 + 按 CVE 调试探测)

- **应用内漏洞利用链切换扩展为四条**（主界面「漏洞利用链」下拉 + 后端配置页）：
  - **WacomUAF（CVE-2026-99491，JANUS-KSU）**：vendored
    [ChaYeWuu/prague-CVE-2026-99491](https://github.com/ChaYeWuu/prague-CVE-2026-99491)
    （Apache-2.0，NOTICE 随目录分发）为 `third_party/wacomuaf` → `libwacomuaf.so`；
    wacom HID 兄弟设备 UAF 全链，无需源码改动（`KSU_MODULE`/`KSU_LABEL`/
    `KSUD_SRC` 注入点上游内置）。运行身份 shell（Shizuku），可信内核范围
    3.13.8–7.3.2。
  - **Prague64560（CVE-2026-64560，Prague-KSU）**：vendored
    [ChaYeWuu/prague-CVE-2026-64560-OS4.0](https://github.com/ChaYeWuu/prague-CVE-2026-64560-OS4.0)
    （Apache-2.0）为 `third_party/prague64560` → `libprague64560.so`；
    posix-cpu-timers 非 leader exec() 竞态 UAF 全链。唯一源码改动：
    `KSU_MODULE_PATH` 改为 `KSU_MODULE` 环境变量可覆盖（对齐 JANUS-KSU 契约），
    其余逐字节一致；上游 fingerprint 门禁（frankel-QEMU/blazer/dada/prague）
    原样保留，`--preflight`（无竞态、无内核写）被调试模式复用为探测。
  - 两个后端的偏移均写死在 `6.12.69-android16-6-g586bfab1b9c5-abogki536749445-4k`
    一个构建（上游验证设备：prague K90 Max / yili K Pad 2 / dada 小米 15 /
    blazer Pixel）。**App 侧 + UserService shell 侧双重内核/设备白名单门禁**，
    未匹配时在暂存任何东西之前拒绝运行，且刻意不提供绕过开关（写死偏移无
    运行时自愈，错内核=垃圾写=panic）。
  - KSU 模块 `.ko` 为用户导入载荷（与 t98260 二进制导入同构：SAF 导入 +
    shell-uid 危险确认弹窗 + 分块 push + 运行时 `KSU_MODULE` 注入 + 移除时
    shell 侧同步清理）；未导入时链仍能到 uid 0，日志明示管理器无法接管。
  - 新 AIDL 表面：`runCveBackend` / `pushCvePayload` / `clearCvePayload`（9/10/11），
    `runProbeBinary` 增加可选 `args` 参数（64560 preflight 探测复用）。
- **调试模式探测按 CVE 分组**（原「泄漏原语」混合组拆分 + 新增五组）：
  通用环境 / 43499 / 98260 / **98937**（perf_open + libperfprobe 二进制）/
  **98499**（uhid + libwacomprobe 二进制）/ **99491**（uhid+wacom 驱动存在性、
  驱动绑定审计）/ **99489**（同族门禁复用探测）/ **64560**（CPU/指纹/设备
  环境 + libprague64560 `--preflight` 安全探测）/ **53361**（AF_UNIX/GC 状态）/
  **43284**（xfrm/ESP 支持）/ **99233**（tracefs 合成事件）。全部为固定命令集，
  en/zh 双语。
- **评估后未集成的文档 CVE**（沿用四轮的合规/可行性判据）：
  - CVE-2026-99233（tracefs 合成事件写）：gsymasd/Aoki-Shinshi 均为 MPL-2.0
    可并入，但整链依赖 98499+99163 读 oracle 与设备级 tracefs 布局，无免调试
    的独立触发器，暂以 99233 探测组前置诊断；待有真机窗口再评估。
  - CVE-2026-53361（AF_UNIX GC UAF，6.1.141–6.1.183 覆盖 PD2352C）：woshigenm
    原版 GPL-2.0-only 不可并入；Aoki-Shinshi MPL-2.0 净室版为 Rust 链且
    LKM/ksud/符号表为不随仓分发的外部件，本期仅加探测组。
  - CVE-2026-43284/43500（DirtyFrag）：linnemanlabs/dirtyfrag-arm64（MIT）存在，
    但 ESP 解密写需要 xfrm SA 配置路径（NET_ADMIN 域），无特权 App 不可达，
    仅保留探测组；iQOO Neo7/Neo8 可用移植均 GPL-2.0/无许可。
  - CVE-2026-49881（Telecom→system_server）与 CVE-2026-46242（Bad Epoll）：
    TLPE/LSPromise/bad-epoll 均无许可证，且 49881 是框架 LPE（root 终态依赖
    DirtyFrag 链尾）、46242 的 Android 完整利用未公开——不集成。
  - CVE-2026-97555/89633（cifs）：四轮已评估，维持不集成（研究夹具依赖）。
- **4.x（CVE-2026-43499）状态**：4.19 路线已在五轮内完成（PD2118C
  `4.19.152-perf+` 内置 profile + kernel_major 校验放宽 4..6）。4.14 评估
  barmxds6ch/ghostlock-pd2156（AGPL-3.0，vivo Y76s PD2156 4.14.186）：
  其 target.h 自标 "GENERATED DRAFT"，slide 泄漏段五个偏移全部为
  TODO=0xDEAD0000（作者明示禁止上机）；xiaobright/ghostlock-hlk-al00（MIT，
  4.14.116 成功）为独立引擎设计（KernelSnitch 自研链 + 页内载荷布局偏移），
  不产出本引擎所需的符号锚点集。**4.14 profile 仍被上游数据阻塞**，缺失项
  已登记 TODO.md；在补齐前不发布半张表（无 slide 锚点的表会误导用户跑
  必 panic 的链）。
- Gradle：新增 `buildWacomUafNative`/`prepareWacomUafJniLibs` 与
  `buildPrague64560Native`/`preparePrague64560JniLibs` 任务（与 TimerRoot 同
  惯例：静态可执行改名 `.so` 打进 jniLibs，打包副本 strip）。APK 附带 7 个
  native 载荷（ghostlock/extract/timerroot/perfprobe/wacomprobe/wacomuaf/
  prague64560）。

### 2026-12-05 (第五轮：第三方致谢登记)

- 新增 `ACKNOWLEDGEMENTS.md`：README「来源与许可证」之外新增的第三方引用单独登记（用哪个写哪个，没用到的不写）；首两条为 PD2118C `4.19.152-perf+` profile 的偏移交叉验证源（Linkenpro/ghostlock-pd2118c-4.19.152 Apache-2.0、stellaqwq/ghostlock-root5-pd2118c AGPL-3.0-only，仅引用事实性偏移数据）。
- README「来源与许可证」末尾新增指向 `ACKNOWLEDGEMENTS.md` 的入口。

### 2026-12-05 (第四轮：收尾 + woshigenm 泄漏原语)

- **上轮收尾**：README 顶部风险提示（用户提供原文）；导入自定义 t98260 二进制前的
  shell（uid 2000）安全确认弹窗（「仍然导入」红色按钮）；高级设置最底部新增
  「关闭 vr.ko 绕过」开关（非 vivo/iQOO 设备兼容选项，原生 `--no-vr-guard` 短路
  W1c/W2b，注明未经其他品牌测试）；关于页版本号连击 5 次解锁调试模式（仿
  Android 开发者选项）；高级设置出现「调试模式」入口，内置固定探测命令集
  （通用环境 / 43499 / 98260 / 泄漏原语四组，不支持自定义），授权方式可选
  Shizuku（shell uid 2000）或应用自身用户；推荐 Shizuku 的内核在未开启
  Shizuku 时状态卡由「受支持」改为「Shizuku 未授权」并说明提权需要 Shizuku。
- **woshigenm 泄漏原语 vendored（MIT，致谢见 README）**：
  - [CVE-2026-98937](https://github.com/woshigenm/CVE-2026-98937) perf 内核
    调用栈权限绕过 → `third_party/cve98937`，构建为 `libperfprobe.so`
    （静态 PIE），调试模式一键运行（应用用户或 Shizuku/shell，shell 为已验证
    域）；输出内核调用栈帧，配合 vmlinux 可推 KASLR slide。
  - [CVE-2026-98499](https://github.com/woshigenm/CVE-2026-98499) wacom
    ToolSerial 越界读 → `third_party/cve98499`，构建为 `libwacomprobe.so`；
    需要可写 /dev/uhid（通常仅 shell 用户具备）且 wacom 驱动可绑定，作为
    Shizuku 路径的链组件诊断。
  - 两个原语均为信息泄漏（无提权终态），当前作为调试模式诊断与后续 backend
    的 KASLR oracle 储备；Gradle 任务 `buildPerfProbeNative` /
    `buildWacomProbeNative` 随 APK 打包（jniLibs 静态 PIE 惯例）。
- **4.19 vivo/iQOO 适配（首个 4.x 内置 profile，实验性）**：新增
  `4.19.152-perf+.conf`——iQOO Neo5 活力版（PD2118C / V2118A，SM8250，
  PD2118_A_9.5.3）。全部偏移取自该固件 boot.img kallsyms 与逐指令反汇编
  （ghostlock-pd2118c-4.19.152 Apache-2.0 与 ghostlock-root5-pd2118c
  AGPL-3.0 两个独立移植交叉验证）：vivo 剥离 init_task 符号后由
  init_thread_union 锚点推导；init_cred 由镜像内形状特征扫描且两仓一致；
  cred/comm/tasks 有四处反汇编互证。select_stack 路由（waiter_shift=0）、
  kernelsnitch mm_struct_sz=0x3c0、cred 模板按 4.19 布局（caps@0x28、
  CAP_FULL_SET=0x3fffffffff、ref_count=0——init_cred 引用为静态对象且
  select_stack 的 W2 直接写 &init_cred 指针，页内拷贝不被消费）。
  kernel_major 校验放宽为 4..6（ProfileMerger + 配置控制器）。未做真机
  端到端验证，表内注明 vr.ko 家族常量未实测与换固件重推的要求。
- **评估后未集成的 woshigenm CVE**（依赖超出无特权 App 能力的研究夹具）：
  CVE-2026-97555（cifs DACL 堆溢出：需 cifsacl 挂载 = CAP_SYS_ADMIN 与攻击者
  SMB 服务器）、CVE-2026-89633（cifs SMB1 coalesce_t2：同需恶意 SMB1 服务器，
  挂载需 CAP_SYS_ADMIN——普通 App 无此权限，作者仓库亦明示 privileged gate）。

### 2026-11-29 (第三轮真机反馈)

- **「内置 998KB 失败、release 8MB 成功」之谜——二者是同一构建**：对 f62fc58 与
  33b70ca 两个 CI 产物做了逐字节对比：release 的 `libtimerroot.so`（9,278,200 B）与
  APK 内打包的 `lib/arm64-v8a/libtimerroot.so`（1,022,752 B）**四个 PT_LOAD 段完全
  同源**，唯一差异是 ELF 头里 5 个字节（`e_shoff/e_shnum/e_shstrndx`——
  `llvm-strip` 移除 `.symtab/.strtab/.debug_*` 后的目录指针改写）。release 资产带全量
  DWARF 未 strip，APK 内是 strip 后的同一次编译。**功能零差别**——真机上「导入 8MB
  才成功」的差别来自运行时条件（slab 合并状态、时机），不是二进制本身；内置版失败的
  根因（cred_req 表值 0xb0 vs 合并后 0xb8/0xc0）已由 f62fc58 的直方图签名自愈修复。
  未 strip 资产的成因：CI 先 build+strip `build/native/libtimerroot.so`，随后 Gradle
  `buildTimerRootNative`（全新工作区无任务历史，永不 UP-TO-DATE）重跑 `build.sh`
  覆盖回未 strip 版本并被上传。现在该 Gradle 任务自带 doLast 原地 strip：release 资产
  与 APK 内二进制逐字节一致，下载体积 9.3 MB → 1.0 MB。
- **自动拉起管理器闪退**（拉起即闪退、手动重开正常）双管齐下：
  - 根脚本（`ghostlock-ksu.sh`）末尾新增 `am force-stop <manager>`：提权前就开着的管理器
    进程在半初始化的 KernelSU 上被 launch intent 恢复时会闪退，force-stop 保证拉起的是
    冷启动进程（无进程时是 no-op；原生侧自带拉起路径早有同样的 force-stop，App 侧拉起
    一直缺这一步）；
  - App 侧拉起前固定 3 s settle 延迟并写日志（`[*] launching root manager in 3s`），
    覆盖 ksud 首轮初始化与管理器启动的竞态。两条链（43499/98260）共用此路径。
- **98260 进度可见性**（原来整条链是一堵同色墙、长等待阶段零反馈）：
  - UserService 不再用 `<k>` 前缀转发 t98260 输出/预检 banner/handoff 日志，改为原样
    转发——`[+]` 绿、`[*]` 黄、`[!]`/`[-]` 红，与 43449 链的原生日志同规则；
  - `FormatLogUseCase` 新增 `<t>` 链路标记与 `LogTone.TimerRoot`（天蓝 #7DD3FC）：
    UserService 自己的 98260 状态行有了独立颜色；`[t] <stage> <ms>` 阶段时间行染进度
    蓝；`[cred] attempt=… failed` 这类带失败字样的诊断行按 Error 红；
  - 内核侧最长的静默阶段（kernelsu 模块驻留等待，上限 60 s）每 5 s 打一条心跳
    `[*] waiting for the kernelsu module (Ns)`。
- **日志面板清空按钮**：执行日志 sheet 标题栏新增垃圾桶图标（miuix `Delete`），
  与复制按钮并列，一键清空当前日志；运行中清空安全（后续日志行继续追加）。

### Synced from upstream (LSPosed/LSPrivilege, fork point 6641116 → d1dbb2d)

- **APatch 管理器支持**（上游 #988 全量移植，含我方仓库冲突的手工合并）：
  - 管理器扫描/交接识别 `libapd.so`（`me.bmax.apatch`），`/proc/modules` 同时观察
    `kernelsu` 与 `kernelpatch`，root 探针追加 `kp -c`；
  - 根脚本按守护进程切换 `[ksu]`/`[apd]` 日志标签，`apd` late-load 免 `--kmi` 参数；
  - **TimerRoot 链同步接入 APatch**：`runTimerRoot` AIDL 增加 `managerPackage` 参数，
    shell 侧 `stageKsud` 改走 `ManagerScanner.resolveDaemonBinary`（此前只认
    `libksud.so`，装了 APatch 的设备 98260 交接会静默缺守护进程）；
  - **FolkPatch（APatch 分叉）零核心适配**：两版发布包名 `me.yuki.folk`（LyraVoid）与
    `folk.zakodan`（第三方重打包）继续打包 `libapd.so`、内核模块同为 `kernelpatch`，
    只需把包名加进 `BUILTIN` 扫描列表即被自动识别。
- **victim 校验管道 3 秒 poll 超时**（上游 #993）：vivo `vr.ko` tagB 场景下子进程僵尸化
  会让 uid 管道永远静默，旧的阻塞 read 直接挂死整轮攻击；三处校验读全部带界。
- **内核 profile 新增**（上游 4 提交）：OPPO A78 5G 新 OTA（6.6.118）、Sharp AQUOS
  sense10 SH-M33（6.1.157）、Xiaomi MIX Fold 3（5.15.178/5.15.194）、Honor 400
  DNY-NX9（Android 16，5.15.180）。

### Fork identity

- **应用改名 Ghostlock Vivo**，包名迁至 `io.github.masgzy.ghostlock.vivo`
  （app/profile-core 源码树、AIDL 包路径、vendored zstd Java 包、proguard、CI 产物名
  `GhostlockVivo-release.apk` 同步迁移；安装即新身份，旧 `com.ghostlock.app` 数据不迁移）。
- 按用户决定**不跟随上游改名 LSPrivilege**；文档/关于页链接指向本仓库 docs。

### Fixes & improvements (fork)

- **98260 执行门控**：TimerRoot 链下 Shizuku 未就绪时运行按钮直接置灰（点按浮层打开
  98260 配置页说明原因），不再进入 runner 内部才报错；GhostLock 链保持原门控。
- **W3 seccomp 清除成功率**：
  - slab 清理从「仅第一轮尝试」改为每轮尝试前都清（沿用 W2+W3 链轮首的清理节奏，
    上轮失败喷射的页不再堆积在 slab 里拉低下一轮命中率）；
  - leaf 方向探测尝试 4 → 6 次（探测失败代价是整轮 victim 重来，探测本身很便宜）。
- **远程全量包分块读取重试**：`HttpRangeReader.read` 单次范围请求对瞬时失败
  （超时/连接中断/短读/CDN 5xx）带指数退避重试（4 次，500ms 起）；8 GiB 包数百次
  分块请求中任何一次抖动不再中止整个解析。Range 头被服务端忽略（200 应答）仍快速失败。
- **测试同步**：`remote-main-6x-offsets.json` fixture 补齐 Sharp AQUOS sense10 与
  OPPO A78 新 OTA 两条（由 conf 直接生成，等价性测试 70 → 72 条全绿）；
  `ManagerScannerTest` 覆盖 FolkPatch 包名。
- 文档链接（MediaTek 取值文档、profile schema）指向本仓库。

## 2026-11-28 (目标真机 16.2.17.0 日志回归)

针对 224a2c6 构建在 vivo 目标真机（6.1.145-android14-11-maybe-dirty，16.2.17.0）上
的 TimerRoot 日志：`[cred] attempt=0..3 R=0 hello=0 recs=0 task_recs=1 failed` →
`cred leak failed`，随后 `another GhostLock process is already running` 与
`Cannot run program .../t98260: No such file or directory`。

- **98260 cred 泄漏窗口**（`timer98260.c leak_cred`）：fork 后原为固定 `usleep(50ms)`
  再停 trace；在小核繁忙/调度延迟下子进程尚未 execve，exec 的 cred 分配落在窗口之外
  （task_recs=1 说明 fork 的 task_struct 已捕获、R=0 说明 exec 的 cred 没有）。改为
  先 `poll` 等待子进程 hello（hello 在 execve 之后写出，上限 2 s，ring 16 MiB 足够），
  再 `trace_stop`/读 ring；hello 校验沿用原 `CHILD_HELLO`。
- **cred 泄漏失败诊断**：R=0 时打印子进程自身 `kmem_cache_alloc` 的 `(bytes_req,
  bytes_alloc)` 直方图（限定 cred 可能的尺寸区间），一次 `logf` 输出，用于区分
  「表里 `off.cred_req` 与实际不符」和「exec 根本不在窗口内」；新增 `IC_CRED_REQ` /
  `IC_CRED_ALLOC` 环境覆盖便于不改表复测。
- **cred 签名运行时自愈（slab 合并）**：真机直方图确认根因——表里 `off.cred_req=0xb0`
  （BTF `sizeof(struct cred)`，kernel_cap_t 4 字节对齐的正确值），但 vivo 6.1.145 的
  `cred_jar`(0xb0, slot 0xc0) 与一个 object_size=0xb8 的已有 cache **SLAB 合并**，trace
  的 bytes_req 报合并后 cache 的 0xb8（fork+exec 恰好 2 次），BTF 在提取期不可能知道。
  现在 `leak_cred` 在表签名 0 命中且 hello 已到时，从同一窗口的直方图里找**唯一的
  「恰好 2 次 + cred 尺寸区间」对**（fork 的 prepare_creds + exec 的 prepare_exec_creds
  是该窗口内唯一 count==2 的形状），采用后原地重扫；歧义/缺失则保持表值并照旧失败。
  宿主单测 `tests/cred_discovery_test.c` 用真机直方图全量回放（含歧义与跨 pid 用例），
  已接入 CI。
- **calibrate_base 对齐偏好**：同一 boot 两次校准曾给出 484 票对齐的
  `0xffffff7f80000000` 与 62 票**未对齐**的 `0xffffff7ddcce4000`——线性映射基址在本
  机型族 2 MiB 对齐，未对齐候选必是 (slab,pfn) 错配票，若被选中会把后续 physmap
  写全部打偏。现在 2 MiB 对齐且票数过阈值的候选优先，弃用未对齐最高票并留日志。
- **重复绑定导致 t98260 被删**：`ShizukuExploitRunner` 的两条链在 `onServiceConnected`
  用 `connected.compareAndSet(false,true)` 只放行首次投递。此前 Shizuku 对同一连接
  重投递时，第二条流在第一条已 stage 好二进制后执行 `clearTimerRootBinary()` 的
  reconcile，把 `t98260` 删掉，第一条 exec 得到 ENOENT，而第二条的
  "another GhostLock process is already running" 被当成结果。
- **UserService 单运行所有权**：`running` 布尔改为 owner 线程 `AtomicReference`，运行
  中拒绝重复调用，owner 线程已死的残留标记自动接管；`clearTimerRootBinary` 在有运行
  时不再删 `t98260`；二进制 stage 改为 `t98260.staged` 临时名 + rename，目标不再经历
  "不存在"的中间态。
- **vendor_boot.img 自拷贝被删**：ViewModel 把用户选的镜像缓存为 `filesDir/vendor_boot.img`
  后又调用 `stageVendorBootImage` 把它 `copyTo` 到同名文件；Kotlin `copyTo(overwrite=true)`
  先删目标再开源文件，源=目标时直接把镜像删掉（日志随后报
  `cannot read .../vendor_boot.img: No such file`）。新增 `copyIntoPlace`：同文件 no-op，
  否则临时名 + rename；`stageVendorBootFile`/`stageUefiFile` 同样走它。
- **vendor_boot 包内导出不再误删**：`dumpVendorBootFromPackage` 改为导出到
  `vendor_boot.img.dump`、校验魔数后再替换；包内没有该分区或导出失败时保留已 stage
  的镜像（原来直接写目标并在失败时 `delete()`）。`.staging`/`.dump` 残留纳入
  `sweepStaleExtractionTemps` 清理。
- **98260 交接**：handoff 脚本的 `ksud late-load` 加 `--allow-shell --package-name
  <manager>`（SukiSU Nova ksud 支持；带标志形式失败且模块未驻留时自动回退纯 `--kmi`，
  上游因官方 ksud 不认该标志已将其移除），
  真实 exit code 单独捕获；APatch（`apd`）无 late-load，脚本直接记录并以 1 退出。
  UserService 传 `IC_KSU_NO_LAUNCH=1` + `IC_KSU_PKG`：核心只负责等待 `kernelsu`
  驻留，管理器拉起交回 App（原来 `am start -n me.weishu.kernelsu/.ui.MainActivity`
  在 SukiSU Nova 设备上必然失败并把成功的提权报成 handoff incomplete）。原生侧
  `IC_KSU_PKG` 可覆盖管理器包名，`am start` 改为解析 launcher activity，失败回退
  `monkey`。
- 日志修正：`[main] setsid rc=` 的 errno 只在失败时打印；Rust 提取器
  `info: (CVE-2026-43499 primitive present (` 多出的括号。

## 2026-11-22 (b2532ab)

- CI 修复：Robolectric android-all jar 改走 Gradle 解析 + 阿里云镜像，依赖传输 429
  指数退避（`455e159` + `b2532ab`，此后 CI 全绿）。
- REPLACE_ZSTD 解码 NoSuchFieldError 修复：aircompressor 2.0.2 vendored 进
  `data/ota/zstd/`，`sun.misc.Unsafe.ARRAY_BYTE_BASE_OFFSET` 静态字段读改为
  `Unsafe.arrayBaseOffset(byte[].class)`（新 ART 已移除该字段）；测试侧用未修补版
  压缩、真机侧用修补版解码，同一份实现。
- 98260 假成功修复：vendor 预检（`t98260 info` 静默即不兼容构建）+ 结果判定改为
  要求 `[+] root confirmed` / `[+] fake chain complete` 标记，exit 0 不再误报完成。
- 98260 shell 侧导入二进制压过内置库修复：导入移除时同步清除 shell 侧副本，运行前
  reconcile（`clearTimerRootBinary`）。
- 98260 配置多级菜单、链感知状态框、ic-syms 表归档/指定加载/导出（对齐 GhostLock
  的参数配置/加载配置页）。
- 远程全量包解析 OOM 闪退修复：`RangeChunkStream` 2 MiB 分块流式解码（ZSTD/BZ2 直流），
  XZ 走缓冲路径（≤768 MiB 上限）；本地包经 SAF `LocalFileRangeReader` 原地解析，8 GiB
  包不再整包拷入 filesDir。
- vendor_boot.img 导入与循环式附加镜像流程（vivo/iQOO vr.ko 偏移探测）。

## 前情（2026-11-21 及更早）

- vivo 双链：Ghostlock（CVE-2026-43499）+ TimerRoot（CVE-2026-98260，经 Shizuku
  shell 域运行 t98260）。
- W1c `__tracepoint_sys_exit` 探针全局解除、W2b 每任务标签清除（标签偏移从
  vendor_boot 的 `vr.ko` 实时探测）。
- ic-syms 符号表解析（boot.img / OTA ZIP / URL → t98260 需要的表）。
- SukiSU Nova 随机 `lib<random>.so` 内容签名检测。
- 解析值规范化 + 解析漏斗 catch Throwable（OOM 是 Error 不再杀进程）。
