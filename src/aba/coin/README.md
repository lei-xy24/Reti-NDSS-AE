# `src/aba/coin` — 门限伪随机函数公共硬币（Common Coin）

本目录基于 `src/cryptolib/threshprf`（P-256 椭圆曲线门限 PRF 与离散对数相等性 DLEQ 证明）实现了跨节点异步公共硬币服务（`coin.go`）。

## 核心功能

- **双门限支持**：
  - `NewEngine`：门限为 $f + 1$ 的低门限公共硬币，用于 `Pisa RABA`、`HBBFT ABA`、`Const-MVBA`、`FIN-MVBA-Q` 与 `SQ`；
  - `NewHighThresholdEngine`：门限为 $n - f$ 的高门限选举硬币，用于 `Reti-BFT` 与 `Reti-BFT-Opt`，确保至少有 $f + 1$ 个诚实节点进入选举阶段后硬币值才可被重构，防止敌手提前获知主节点并定向阻断。
- **确定性多字节输出与防重安全**：每个硬币实例按 `(epoch, instance, round)` 域分离生成不可预测的伪随机字节摘要，自动校验每份份额的 DLEQ 证明并缓存重构结果，供单选主或多主不重复抽样直接读取。
