# `src/aba/pisa` — Pisa 可重提有偏 RABA 与 Pillar 无偏 ABA

本目录实现了支持**外部有偏快速终止与重提议（Reproposable Biased ABA, Pisa RABA）** 及 **标准无偏 Pillar ABA** 的统一异步二元共识引擎（`aba.go` 与单元测试 `aba_test.go`）。

## 核心特性

- **双模式复用（`SetBiasRoundZero`）**：
  - **Pisa RABA 模式（默认开启）**：服务于 `FIN`、`FIN-NG`、`Reti-BFT` 与 `Reti-BFT-Opt`。允许初始投 `0` 的节点在随后观察到外部条件满足（如对应可靠广播或 `RA` 完成交付）时调用重提议接口补充投 `1`，并在第 0 轮将硬币固定偏向 `1`，使正常路径无需消耗门限硬币网络交互即可在常数步内快速决定 `1`；
  - **Pillar ABA 模式（关闭零轮偏置）**：服务于 `SQ`（`MR17 MBA`），在第 0 轮即调用真实公共硬币，满足标准无偏二元共识安全性。
- **并发多实例隔离与历史回收**：按 `(epoch, instance)` 细粒度分片管理状态，支持单轮并发运行 $n$ 路独立实例并在 `ClearInstances` / `ClearEpoch` 时彻底释放内存。
