# `src/broadcast/prbc` — 可证可靠广播（PRBC）

本目录依据 **Dumbo (CCS 2020, Dumbo2 Algorithm 2)** 实现了**可证可靠广播（Provable Reliable Broadcast, `prbc.go`）**，供 `Dumbo (19)` 串行 ACS 协议使用。

## 协议机制

- 在底层 `src/broadcast/ecrbc` 完成某个实例 $(ep, j)$ 的可靠广播交付后（`OnRBCDeliver`），各副本为 `(ep, j)` 生成 BLS12-381 `DONE` 签名份额并广播；
- 收齐同一实例的 $f + 1$ 个合法 `DONE` 份额即可聚合成定长 BLS 可用性证书 $QC_j$（由于底层为完整 RBC，只要有 $1$ 个诚实节点签出 `DONE`，全网所有诚实节点最终必然都能完成该 RBC 交付）；
- 当收齐至少 $n - f$ 个不同发送者的 $QC_j$ 后，`WaitQuorumFinishes` 返回紧凑的指标映射供上层 `CKPS01 MVBA` 构造带外部谓词校验（`ValidateIndicator`）的提案。
