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
