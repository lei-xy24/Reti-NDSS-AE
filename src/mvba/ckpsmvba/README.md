# `src/mvba/ckpsmvba` — Cachin-Kursawe-Petzold-Shoup (CKPS01) MVBA

本目录依据 **CKPS01 (CRYPTO 2001)** 与 **Dumbo (CCS 2020, Dumbo2)** 实现了经典的 $O(n^3)$ 异步多值验证拜占庭共识引擎（`mvba.go`），供 `Dumbo (19)` 串行 ACS 使用。

## 协议流程

1. **一致广播阶段（`CBC`）**：每个节点输入经外部谓词校验的提案（含至少 $n - f$ 个 `PRBC` 可用性证书），收集 $2f + 1$ 个 BLS 投票合成唯一的 `CBC` 完成证明 $W_i$；
2. **提交分布广播阶段（`Commit-RBC`）**：收齐至少 $n - f$ 个节点的 $W_j$ 后，各节点通过可靠广播公布其本地见到的完成向量；
3. **随机排列 + 串行 `HBBFT ABA` 裁决**：调用公共硬币导出候选提议者排列，按序对候选主节点运行 `src/aba/hbbft` 二元共识，首个获得 `ABA = 1` 且提案已恢复的候选者提案即作为全网唯一输出。
