# `src/broadcast/wbrbc` — 多槽流式弱可靠广播与按需恢复

本目录实现了无签名并行协议 **`FIN-NG (18)`** 的后台数据面引擎（`wbrbc.go` 与单元测试 `wbrbc_test.go`）。

## 核心机制

- **常态无编码流式广播**：每个副本按槽位编号 $s = 1, 2, \dots$ 并发广播完整交易批次（受 `ngPipelineDepth` 流水窗口与可选 `fairnessBeta` 公平性限速调节），接收端仅对单块计算域分离 SHA-256 摘要（`FINNG-WBRBC-V1`）并通过轻量哈希 `ECHO / READY` 完成弱可靠交付；
- **连续前沿推进与缺块按需 `Pull`**：引擎维护各发送者已连续 `wr-deliver` 的最高槽位向量 `current`，实时回调唤醒控制面 `avwbrbc`；当 `FIN-MVBA-Q` 提交某链槽位 $s$ 而本地仅收到哈希尚未拿到原文时，`WaitOrPullPayload` 自动通过 $(f+1, n)$ Reed-Solomon 分片与 Merkle 校验向邻居拉取并重构缺失负载，同时在提交后通过 `PruneCommittedSlots` 滑动释放旧槽位内存。
