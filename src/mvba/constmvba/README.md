# `src/mvba/constmvba` — 无签名常数轮 MVBA（Const-MVBA）

本目录实现了 **FIN (CCS 2023)** 提出的**无公私钥签名、期望常数轮异步 MVBA** 协议（`mvba.go`），供 `FIN (17)` 串行 ACS 裁决本轮应打包提交的 $n - f$ 个 `ECRBC` 批次位向量。

## 协议流程

- 各副本通过 `src/broadcast/wrbc` 广播其本地观察到的 `ECRBC` 交付位向量；
- 当收齐 $n - f$ 个已 `wr-deliver` 的 `WRBC` 实例后进入循环视图：调用 $(f+1)$ 门限公共硬币随机选举主节点 $l$，若本机已观察到主节点 `WRBC_l` 完成交付则向 `Pisa RABA` 投 `1`（在等待期间迟到交付亦可触发 `RABA` 重提议 `1`）；
- 一旦 `RABA` 输出 `1`，持有主节点位向量原像的诚实节点广播 `MVBA_DISTRIBUTE` 协助尚未拿到原像的节点完成哈希核验与输出。
