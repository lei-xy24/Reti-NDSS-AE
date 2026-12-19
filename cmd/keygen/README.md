# `cmd/keygen` — 离线密码学密钥生成工具

本目录实现了 `bftlib` 的统一离线密钥分发程序（`main.go`），模拟可信设置阶段（Trusted Setup / Bulletin PKI 注册），为规模为 $(n, f)$ 的集群一次性生成全部 10 种协议所需的对称与非对称密钥文件。

## 生成的 5 类密钥

执行 `keygen <n> <f>` 后，会在项目根目录的 `etc/` 下为每个副本 `0 .. n-1` 生成以下密钥子目录：

1. **`etc/thresprf_key/`**：低门限 $k = f + 1$ 的 P-256 门限伪随机函数（Threshold PRF）密钥份额，供 `FIN`、`FIN-NG`、`Dumbo`、`Pisa/HBBFT ABA` 及 `SQ` 的公共硬币使用；
2. **`etc/thresprf_high_key/`**：高门限 $k = n - f$ 的 P-256 门限 PRF 密钥份额，供 `Reti-BFT` 与 `Reti-BFT-Opt` 的高门限选举硬币使用（防止敌手提前预测未来主节点）；
3. **`etc/mac_key/`**：每对节点 $(i, j)$ 之间的对称 HMAC-SHA256 通道认证密钥，用于所有点对点消息认证；
4. **`etc/bls_key/`**：基于 `gnark-crypto` BLS12-381 的公私钥、聚合公钥及 $(f+1) / (2f+1)$ Boldyreva 门限密钥，供 `Dumbo`、`sDumbo`、`Dumbo-NG`、`JUMBO` 使用；
5. **`etc/ecdsa_key/`**：基于 P-256 的 Bulletin-PKI 普通数字签名公私钥对，供 `Reti-BFT`、`Reti-BFT-Opt`、`Mysticeti-C`、`sDumbo` 与 `Dumbo-NG` 使用。

## 用法示例

```bash
# 为 n=4, f=1 的本地集群生成密钥
go run ./cmd/keygen 4 1

# 指定目标工作目录生成 n=31, f=10 的密钥
go run ./cmd/keygen -home /path/to/bftlib 31 10
```
