# `src/cryptolib/threshprf` — P-256 门限伪随机函数（Threshold PRF）

本目录实现了基于 NIST P-256 椭圆曲线 Shamir 秘密共享与 **Chaum-Pedersen 离散对数相等性（DLEQ）非交互零知识证明** 的可验证门限伪随机函数，无需双线性配对即可为无签名协议（`FIN`、`FIN-NG`、`SQ`）和 `Reti` 系列协议提供抗拜占庭伪造的公共硬币。

## 核心文件说明

- **`prf_p256.go`**：实现 Hash-to-Curve 映射 $H(x) \in \mathbb{G}$、部分求值 $y_i = s_i \cdot H(x)$、防篡改 DLEQ 证明生成与校验，以及收齐 $k$（$f+1$ 或 $n-f$）个合法份额后在指数上做拉格朗日插值重构唯一伪随机点 $y = s \cdot H(x)$。
- **`util.go`**：密钥份额序列化、目录读写（支持默认 `thresprf_key` 与高门限 `thresprf_high_key` 双子目录）及大整数编码辅助函数。
- **`prf_test.go`**：覆盖不同门限与规模下的份额校验、伪造份额拒绝及插值一致性单元测试。
