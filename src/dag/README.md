# `src/dag` — 基于有向无环图（DAG）的共识引擎目录

本目录存放采用结构化有向无环图（Threshold Logical Clock DAG）范式的 BFT 共识引擎实现，与传统的“广播层 + MVBA/ABA 轮次层”异步协议形成架构互补。

## 子目录说明

- **`mysticeti/`**：实现 NDSS 2025 论文 *Mysticeti: Reaching the Latency Limits with Uncertified DAGs* 中的 **Mysticeti-C** 无证书 DAG 引擎、隐式证书/跳过模式识别器、3 消息延迟直接/间接决策算法以及广域网友好型单播缺块同步机制。
