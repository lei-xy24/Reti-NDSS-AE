# `src/broadcast/apdb` — 异步可证分发广播（APDB）

本目录实现了 JUMBO / Dumbo-MVBA（Section VI Definition 5 & Figure 14）中的**异步可证分发广播（Asynchronous Provable Dispersal Broadcast, APDB）** 原语（`apdb.go`），用于把较大的 MVBA 提案向量转换为定长 `~90 B` 的紧凑分发锁（`Lock`），将 MVBA 协商阶段的通信复杂度与提案体积彻底解耦。

## 核心阶段

1. **可证分发阶段 `PD`（Provable Dispersal）**：提议者将输入载荷做 $(f+1, n)$ Reed-Solomon 编码与分片 Merkle 树计算，向各节点单播对应分片及 Merkle 路径；收齐 $2f + 1$ 个 BLS 签名回执后聚合成定长 `Lock`（含 Merkle 根与聚合 QC）。
2. **按需重构阶段 `RC`（Reconstruction）**：当 `sMVBA` 选定唯一获胜 `Lock` 后，全网仅针对该单一获胜锁广播各自分片并验证 Merkle 证明，集齐 $f + 1$ 个合法分片即可重构完整原始提案。
