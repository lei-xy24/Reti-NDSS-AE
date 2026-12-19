# `src/cryptolib` — 统一密码学原语抽象层

本目录封装了 `bftlib` 全部协议所需的对称认证、哈希/Merkle 树与三大公钥/门限密码学子系统，并提供磁盘密钥按需加载与内存测试密钥套件一键生成接口。

## 文件与子目录说明

- **`auth.go`**：核心聚合句柄 `Crypto`，统一管理成对节点 HMAC-SHA256 消息认证码（`ComputeMAC` / `VerifyMAC`）、磁盘离线密钥按需加载（`LoadReplicaCryptoSelective`，避免无关协议加载多余曲线密钥）以及面向单元测试的纯内存套件构造器（`NewInMemoryCryptoSuite`）。
- **`hash.go`**：SHA-256 哈希工具与通用任意叶子数（含非 2 的幂规模，如 $n = 31, 61, 91, 151, 241$）的确定性 Merkle 树构建与分支路径校验器。
- **`crypto_test.go`**：成对 MAC、Merkle 证明与内存密码学套件集成测试。
- **子目录**：
  - `bls/`：基于 `consensys/gnark-crypto` 的 BLS12-381 多签、KOSK 二次聚合与 $(n-f)$ 门限选举硬币；
  - `ecdsa/`：基于标准库 P-256 的 Bulletin-PKI 普通数字签名与批量回执验签；
  - `threshprf/`：基于 P-256 椭圆曲线与 Chaum-Pedersen DLEQ 零知识证明的门限伪随机函数。
