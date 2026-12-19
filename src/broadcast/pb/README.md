# `src/broadcast/pb` — 单链可证广播与纠删码互助恢复（PB）

本目录实现了 **Speeding Dumbo (`sDumbo`, NDSS 2022)** 的核心数据面组件——**单链可证广播（1-Chain Provable Broadcast）及按需纠删码恢复机制**。

## 核心文件说明

- **`pb.go`**：单轮两步（`VAL` $\to$ $2f+1$ BLS 部分签名回执 $\to$ 聚合成紧凑可用性证书 $(h, \sigma)$）的可证广播引擎，保证一旦形成证书则至少有 $f + 1$ 个诚实节点持有对应原始数据块。
- **`recovery.go`**：当 `sMVBA` 提交了包含 $n - f$ 个 `(sender, hash, QC)` 的提案向量、而某个副本本地缺失其中部分块原文时，触发 `CallHelp` 请求；持有原文的诚实节点将其做 $(f+1, n)$ Reed-Solomon 编码与 Merkle 证明后回复对应分片（`Help`），使缺块节点以 $O(L)$ 单机入站带宽恢复缺失批次。
