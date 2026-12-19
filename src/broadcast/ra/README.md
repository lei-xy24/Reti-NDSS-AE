# `src/broadcast/ra` — 可靠协商（Reliable Agreement）原语集合

本目录实现了 Reti 协议族将经典单发送者可靠广播（RBC）推广为**多输入源可靠协商（Reliable Agreement, RA）** 的两种纠删码协议变体及对应单元测试（`ra_test.go`）。与 RBC 不同，RA 没有单一指定 dealer，而是由所有诚实节点在收齐外部有效证据后共同输入相同目标值并达成可靠交付。

## 核心文件说明

- **`ct.go`**：**CT-RA**（`CTEngine`），用于原版 `Reti-BFT (24)` 的大块纠删码恢复协商。输入节点提供各槽位对应的 Merkle 根与本机所属的第 $i$ 号 RS 分片，通过 `ECHO` 交换分片并在 $2f + 1$ `READY` + $f + 1$ 分片译码成功后输出完整多块载荷。
- **`opt_ct.go`**：**Optimistic CT-RA**（`OptCTEngine`），用于优化版 `Reti-BFT-Opt (26)` 的**双轨乐观无分片可靠协商**：
  - **乐观快路径（零分片传输）**：已从传输阶段 `SEND` 缓存了完整原始块的节点直接广播仅几十字节的轻量摘要消息 `ECHO-FULL`，收齐 $2f + 1$ 个同摘要确认后发 `READY`，全过程网络上不重传任何交易分片；
  - **异步回退慢路径（按需分片补齐）**：若节点本地缺失某槽位原文或在超时窗口内未集齐乐观法定人数，则无缝回退至标准 RS 分片收集与译码重构，兼顾常态 `1.0×` 带宽与最坏情况纯异步活性。
- **`fast_ct.go`**：**Fast-CT-RA**（`FastCTEngine`），用于 `Reti-BFT-Fast (28)` 的**零 RS 原文哈希承诺可靠协商**：以 $d_s = \text{SHA256}(V_s)$ 聚合摘要 $H_{\text{bundle}}$ 作为唯一投票主承诺，仅本地持有完整已验证原文的节点广播 `RA_FAST_ECHO_FULL`（常态全链路 0 次 RS 编码/译码），缺块慢路径通过 `RA_FAST_ECHO_FRAG` / `RA_FAST_FRAG_REQ -> RA_FAST_FRAG_RESP` 惰性拉片重构并强制校验 $\text{SHA256}(V'_s) == d_s$ 后再投票或输出。
