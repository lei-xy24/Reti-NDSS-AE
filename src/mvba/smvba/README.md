# `src/mvba/smvba` — Speeding MVBA ($O(n^2)$ 高速异步 MVBA)

本目录依据 **Speeding Dumbo (NDSS 2022)** 实现了业界广泛采用的 $O(n^2)$ 二次消息复杂度高速异步 MVBA——**`sMVBA`**（`mvba.go` 与单元测试 `smvba_test.go`），同时支撑 **`sDumbo (20)`**、**`Dumbo-NG (21)`** 与 **`JUMBO (22)`**（作为 `Dumbo-MVBA` 内核）。

## 协议流程

1. **强可证广播（Strong Provable Broadcast, `SPB`）**：提议者连续执行两轮可证广播投票，第一轮收集 $2f + 1$ 个 BLS 签名生成锁定证书（`Lock QC`），第二轮收集 $2f + 1$ 个签名生成完成证书（`Finish QC`），并在收齐 $n - f$ 个 `Finish QC` 后进入视图选举；
2. **BLS 门限硬币选主**：利用门限为 $n - f$ 的 BLS 唯一确定性门限签名构造每视图公共选举硬币，一步选出主节点 $l$；
3. **无 ABA 快路径裁决（`HALT` / `PreVote` / `Vote`）**：若主节点 $l$ 已有 `Finish QC`，全网直接广播 `HALT` 一步终止输出（快路径仅需数次往返，无需运行二元 ABA）；否则通过携带 `Lock QC` 或空锁证明的 `PreVote -> Vote` 两阶段投票安全完成视图切换或锁值提交。
