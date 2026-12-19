# `src/aba` — 异步二元/多值拜占庭共识与公共硬币原语

本目录提供异步 BFT 协议突破 FLP 不可能性定理所需的随机公共硬币（Common Coin）以及多种异步二元/多值拜占庭共识（ABA / RABA / MBA）实现。

## 子目录说明

| 子目录 | 原语名称 | 服务协议 | 核心特性 |
| :--- | :--- | :--- | :--- |
| `coin/` | 门限 PRF 公共硬币 | `FIN`、`FIN-NG`、`Dumbo`、`Reti-*`、`SQ` | 基于 P-256 DLEQ 零知识证明的 $(f+1)$ 低门限硬币与 $(n-f)$ 高门限选举硬币。 |
| `pisa/` | Pisa RABA / Pillar ABA | `FIN`、`FIN-NG`、`Reti-BFT`、`Reti-BFT-Opt`、`SQ` | 支持 `biasRoundZero` 开关：开启时为带外部有偏快速终止的 Pisa RABA，关闭时为标准 Pillar ABA。 |
| `hbbft/` | HoneyBadger / MMR ABA | `Dumbo`（`CKPS01 MVBA`） | 经典三阶段（`BVAL` / `AUX` / `CONF`）异步二元共识协议。 |
| `mba/` | MR17 多值拜占庭共识 | `SQ`（$\text{SQ}_h$） | 基于 Mostéfaoui & Raynal 2017 的无签名异步多值拜占庭共识（Multi-valued BA）。 |
