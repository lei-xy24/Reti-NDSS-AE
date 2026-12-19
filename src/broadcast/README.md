# `src/broadcast` — 异步数据广播、可证分发与可靠协商原语集合

本目录定义了通用广播接口（`broadcaster.go`），并在 11 个子包中实现了 `bftlib` 各协议所需的可靠广播（RBC）、纠删码广播（ECRBC）、弱可靠广播（WRBC）、可证可靠广播（PRBC/PB/QCBroadcast/APDB）、一致性见证广播（PCBW）、可靠协商（RA）以及门限解密份额广播（TPKE）原语。

## 子目录概览

| 子目录 | 原语名称 | 服务协议 | 密码学依赖 |
| :--- | :--- | :--- | :--- |
| `ecrbc/` | Cachin-Tessaro 纠删码可靠广播 | `FIN`、`Dumbo`（及通用 RS 编解码库） | SHA-256 Merkle + $(f+1, n)$ Reed-Solomon |
| `wrbc/` | 弱可靠广播（Waiting RBC） | `FIN`（`Const-MVBA` 向量广播） | SHA-256 + 对称 MAC |
| `wbrbc/` | 多槽批量弱可靠广播 + 按需 `Pull` | `FIN-NG` 数据面 | SHA-256 + 按需 RS 编码 |
| `avwbrbc/` | 带外部进度谓词的向量弱可靠广播 | `FIN-NG`（`FIN-MVBA-Q` 控制面） | SHA-256 + 对称 MAC |
| `prbc/` | 可证可靠广播（Provable RBC） | `Dumbo`（Dumbo2 数据面） | `ECRBC` + $(f+1)$ Boldyreva 门限 BLS QC |
| `pb/` | 单链可证广播 + RS `CallHelp/Help` 恢复 | `sDumbo` 数据面（及 `CKPS01 CBC` 组件） | 拼接 ECDSA / 门限 BLS QC + 按需 RS/Merkle 恢复 |
| `qcbroadcast/` | 多槽链式 QC 广播 + 跨链 QC 聚合 | `Dumbo-NG`、`JUMBO` 数据面 | 拼接 ECDSA（`Dumbo-NG`）/ KOSK 二次聚合（`JUMBO`）+ 按需 RS `Pull` |
| `apdb/` | 异步可证分发广播（PD 分发 + RC 重构） | `JUMBO`（`Dumbo-MVBA` 输入压缩） | $(f+1, n)$ RS + Merkle + BLS 90B `Lock` |
| `pcbw/` | 哈希链可证一致广播见证（PCBW） | `SQ`（$\text{SQ}_h$ 数据面与见证） | SHA-256 哈希链 + 对称 MAC（零签名） |
| `ra/` | 可靠协商（Reliable Agreement）三变体 | `Reti-BFT`、`Reti-BFT-Opt`、`Reti-BFT-Fast` | `CT-RA` / `Opt-CT-RA` / `Fast-CT-RA` |
| `tpke/` | `ACS` 后门限解密份额广播与合并 | `Dumbo`、`sDumbo` 原子广播解密轮 | Baek-Zheng $(f+1, n)$ BLS12-381 TPKE + AES-256-GCM |
