# `src/broadcast/wrbc` — 向量等待型弱可靠广播（WRBC）

本目录实现了 **`FIN (17)`**（CCS 2023）中 `Const-MVBA` 内部使用的**无签名向量弱可靠广播（Waiting Reliable Broadcast, `wrbc.go` 与单元测试 `wrbc_test.go`）**。

## 协议机制

- 每个副本 $k$ 在集齐本轮至少 $n - f$ 个 `ECRBC` 数据块交付后，通过第 $k$ 号 `WRBC` 实例广播其长度为 $n$ 的 `0/1` 位向量提案 $V_k$；
- 接收节点校验提案合法性（包含至少 $n - f$ 个 `1`），计算域分离哈希 $h = H(k \parallel V_k)$ 后仅对短哈希执行 `ECHO / READY` 两轮放大；
- 收齐 $2f + 1$ 个同哈希 `READY` 即标记该实例哈希已交付（`QueryStatus` / `QueryReq`），允许节点即使尚未收到原像 $V_k$ 也能安全参与后续硬币选主与 `DISTRIBUTE` 原像互助恢复。
