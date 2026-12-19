# `src/apid` — 异步可证信息分发（APID）原语

本目录实现了 Reti 协议族提出的核心数据面与控制面原语——**异步可证信息分发（Asynchronous Provable Information Dispersal, APID）**，在仅依赖 Bulletin-PKI 普通数字签名（无需双线性配对或门限多签）的前提下，提供轻量级分发证书与确定性共识恢复能力。

## 核心文件说明

- **`optimized.go`**：**Optimized APID**（`OptimizedEngine`），供原版 `Reti-BFT (24)` 使用。分发阶段执行 $(f+1, n)$ Reed-Solomon 编码与分片 Merkle 树计算并收集 $2f + 1$ 回执；恢复阶段无条件单播 `FORWARD` 分片证明并驱动 `CT-RA` + `Pisa RABA` 恢复主节点未决区块区间 `[W[k], le]`。
- **`lazy_optimized.go`**：**Lazy Optimized APID**（`LazyOptimizedEngine`），供优化版 `Reti-BFT-Opt (26)` 使用：
  - **乐观无分片快路径**：`Disperse` 阶段广播 `1.0×` 原始负载，恢复阶段优先发送仅含头部的轻量 `FORWARD-HDR`，驱动 `Opt-CT-RA` 乐观无分片达成一致；
  - **延迟按需编码与多块并发恢复**：仅在节点缺块（`FORWARD-BOT`）回退路径下才按需补发纠删码分片，实现了常态路径零分片重传。
- **`fast_apid.go`**：**Fast-APID**（`FastAPIDEngine`），供零 RS 快路径版 `Reti-BFT-Fast (28)` 使用：
  - **常态彻底零 RS 编码/译码**：发送端直接以 $d = \text{SHA256}(v)$ 与 ECDSA 签名承诺广播 `APID_FAST_SEND`，接收端以 $O(L)$ `SHA-256` 校验落盘，常态全链路 0 次纠删码计算与 0 棵 Merkle 树构建；
  - **缺块宽限期防抖与按需 RS 回退**：遇在途跨洋包短暂未到时启动 `GraceTimer`，在途 `SEND` 抵达即 0ms 唤醒无缝升级为 `ECHO-FULL` 快路径；仅超时仍缺块时才发 `APID_FAST_FWD_BOT` 触发惰性 RS 分片单播与 `SHA256(decoded) == d` 回绑校验。
- **`apid_test.go` / `lazy_apid_test.go` / `fast_apid_test.go`**：覆盖正常多槽分发恢复、常态零分片/零慢路径消息断言、宽限期在途包即时唤醒、恶意发送者沉默/分叉/伪造纠删码树防御、丢包慢路径分片重构等边界场景的单元测试。
