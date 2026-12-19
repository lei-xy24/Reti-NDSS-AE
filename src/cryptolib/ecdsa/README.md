# `src/cryptolib/ecdsa` — Bulletin-PKI ECDSA 数字签名实现

本目录基于 Go 标准库 `crypto/ecdsa`（NIST P-256 曲线，硬件汇编加速）实现了 `Reti-BFT`、`Reti-BFT-Opt`、`Mysticeti-C`、`sDumbo` 与 `Dumbo-NG` 所使用的普通公钥基础设施（Bulletin-PKI）签名套件（`ecdsa.go` 与单元测试 `ecdsa_test.go`）。

## 核心功能

- **零可信门限交互、零双线性配对**：每个验证者独立持有一对 P-256 公私钥，公钥登记在静态名单中，用于：
  - `Mysticeti-C` 的无证书 DAG 区块作者单签名与入站区块验签；
  - `Reti` 系列协议中 `APID` 的回执单签名生成，以及 $(f+1)$ 或 $(2f+1)$ 个不同签名者回执列表的去重合法性校验；
- 支持磁盘 PEM/二进制密钥持久化（`SaveDealerKeys` / `LoadReplicaKeys`）与纯内存快速实例化。
