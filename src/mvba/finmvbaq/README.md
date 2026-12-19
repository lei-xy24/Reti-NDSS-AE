# `src/mvba/finmvbaq` — 具备 $1/2$-Quality 的无签名 MVBA（FIN-MVBA-Q）

本目录实现了为并行多链无签名协议 **`FIN-NG (18)`** 定制的**满足 $1/2$ 输出质量（Output Quality）的无签名异步 MVBA**（`mvba.go` 与单元测试 `mvba_test.go`）。

## 为什么需要 $1/2$-Quality？

在 `NG` 并行多链架构中，若底层 MVBA 允许敌手以接近 `1` 的概率操控最终被选中的提案归属，敌手可长期挑选陈旧槽位向量从而压制诚实节点新块的打包吞吐。`FIN-MVBA-Q` 在无公私钥签名假设下引入双屏障提交集合广播：
- 保证在公共硬币揭晓主节点之前，任何被锁定进候选池的提案集合中至少有一半来自诚实提议者（从而以 $\ge 1/2$ 概率输出诚实节点提交的最新槽位前沿）；
- 结合 `src/broadcast/avwbrbc`、`src/aba/coin` 与 `src/aba/pisa` 在期望常数轮内完成一致输出。
