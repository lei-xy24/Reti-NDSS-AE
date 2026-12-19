# `src/broadcast/ecrbc` — Cachin-Tessaro 纠删码可靠广播

本目录实现了经典的 **Cachin-Tessaro (CT05) 纠删码可靠广播（Erasure-Coded Reliable Broadcast, ECRBC）** 引擎（`ecrbc.go` 与单元测试 `ecrbc_test.go`），同时为全代码库提供通用的 $(f+1, n)$ Reed-Solomon 纠删码编解码工具函数（`ErasureEncoding`、`DecodeData`）。

## 协议机制

- **通信复杂度 $O(Ln + \kappa n^2 \log n)$**：发送者将大小为 $L$ 的批次编码为 $n$ 个大小为 $L/(f+1)$ 的分片（基于 `klauspost/reedsolomon` SIMD 加速），构造 $n$ 叶子 SHA-256 Merkle 树，并在 `SEND` 与 `ECHO` 阶段仅携带单个分片与 $O(\log n)$ 长的 Merkle 验证分支；
- 收齐 $2f + 1$ 个同根合法 `ECHO`（或 $f + 1$ 个 `READY`）后发送 `READY`，收齐 $2f + 1$ 个 `READY` 且利用任意 $f + 1$ 个合法分片完成 RS 译码并重算 Merkle 根严格一致后，触发 `onDeliver` 交付完整负载；
- 服务于 `FIN (17)` 与 `Dumbo (19)`（底层配合 `PRBC`）的数据广播阶段。
