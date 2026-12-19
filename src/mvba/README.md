# `src/mvba` — 异步多值验证拜占庭共识（MVBA）原语集合

本目录汇集了 5 种不同密码学假设与通信复杂度特性的**异步多值验证拜占庭共识（Multi-Valued Validated Byzantine Agreement, MVBA）** 实现，供串行 ACS 与并行多链 NG 协议按需组合调用。

## 子目录对比

| 子目录 | 原语名称 | 服务协议 | 密码学假设 | 消息复杂度 | 核心机制 |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `constmvba/` | `Const-MVBA` | `FIN` (`17`) | 对称 MAC + $(f+1)$ 硬币（零签名） | $O(n^3)$ | `WRBC` + 公共硬币选主 + `Pisa RABA` + `DISTRIBUTE` 原像恢复 |
| `finmvbaq/` | `FIN-MVBA-Q` | `FIN-NG` (`18`) | 对称 MAC + $(f+1)$ 硬币（零签名） | $O(n^3)$ | 满足 $1/2$-quality 的无签名 MVBA（两轮提交屏障防敌手审查） |
| `ckpsmvba/` | `CKPS01 MVBA` | `Dumbo` (`19`) | Boldyreva $(2f+1)$ 门限 BLS + $(f+1)$ 硬币 | $O(n^3)$ | $n$ 路一致广播 `CBC` + 提交广播 `Commit-RBC` + 逐主串行 `HBBFT ABA` |
| `smvba/` | `sMVBA` | `sDumbo`、`Dumbo-NG`、`JUMBO` | 拼接 ECDSA / KOSK BLS QC + $(n-f)$ 门限硬币 | **$O(n^2)$** | 强可证广播 `SPB`（锁与完成证书）+ 选主 + `PreVote / Decide` 两步快路径 |
| `dumbomvba/` | `Dumbo-MVBA` | `JUMBO` (`22`) | KOSK BLS12-381 多签 + Reed-Solomon | **$O(n^2)$** | `APDB.PD` 压缩大提案为 90B `Lock` $\to$ `sMVBA` 选锁 $\to$ `APDB.RC` 单胜者重构 |
