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

### [yijiacloud/ghostlock-cve-2026-43499-4.19-k40](https://github.com/yijiacloud/ghostlock-cve-2026-43499-4.19-k40)（Apache-2.0）

- 用途：**4.19 结构差异交叉验证源**——其 RELA 验证的 target.h 独立确认了
  `4.19.152-perf+` 内置 profile 的关键家族结论（kmalloc 无 memcg 缓存族、
  pipe bufs 落 kmalloc-1024、cred->security 直写 task_security_struct、
  struct seccomp 无 filter_count、rt_mutex_waiter 4.19 布局）。其
  4.19.157-perf 全量偏移（slide 链 + task_struct 13 锚点）已登记为 4.x
  移植的下一数据源（缺 init_cred，见 TODO）。
- 许可说明：仅引用事实性偏移数据与结构差异结论，未复制其代码。

### 已移除的 vendored 后端（CVE-2026-99491 / CVE-2026-64560）

ChaYeWuu 的 JANUS-KSU（prague-CVE-2026-99491）与 Prague-KSU
（prague-CVE-2026-64560-OS4.0）曾以 `third_party/wacomuaf` /
`third_party/prague64560` 并入本仓库。两套内核的偏移写死在单一
6.12.69 prague 构建上，无法提供通用（跨内核）偏移解析，应用内
后端切换已随用户决策一并移除（2026-12-06）。感谢上游的
Apache-2.0 授权与完整披露。
