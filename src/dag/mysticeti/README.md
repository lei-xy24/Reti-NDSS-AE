# `src/dag/mysticeti` — Mysticeti-C 无证书 DAG 共识引擎

本目录严格依据 NDSS 2025 论文 *Mysticeti: Reaching the Latency Limits with Uncertified DAGs*（Section II-C & III-D Algorithm 1–3）实现了 **Mysticeti-C** 无证书 DAG 状态机与线性化提交器。

## 核心文件说明

- **`dag.go`**：无证书 DAG 顶点存储、区块合法性校验、因果祖先同步与滑动窗口内存管理引擎（`Engine`）：
  - 校验每个入站区块的 Bulletin-PKI ECDSA 签名、轮次单调性、首父哈希自链约束以及至少 $2f + 1$ 个上一轮不同作者父块引用；
  - 采用延迟宽限期 + 轮询单播（Deferred Unicast `SYNC_REQ / SYNC_RESP`）拉取乱序缺失祖先块，避免跨洲广域网下的广播风暴放大；
  - 在 `4.5 GiB` 动态字节预算下自动修剪已提交历史轮次的交易载荷并回收旧块头，同时保证未交付（`!Delivered`）因果块永不提前释放。
- **`decider.go`**：严格对应论文 Algorithm 1–3 的图模式识别与决策器：
  - 通过带记忆化缓存（`supportCache`、`linkCache`）的深度优先搜索识别隐式跳过模式（`SkippedProposer`）与隐式证书模式（`IsCert` / `SupportedProposer`）；
  - 对每轮多提议槽位（默认 `waveLength = 3`、`numOfProposers = 2`）逆序执行 3 消息延迟直接决策（`TryDirectDecide`）与锚点递归间接决策（`TryIndirectDecide`），并将新提交锚点的因果子图按确定性拓扑序线性化输出。
- **`mysticeti_test.go`**：覆盖无故障 3 步直提、主提议者崩溃跳过、乱序孤儿块单播同步恢复以及多节点提交序列严格一致性的单元测试（支持 `-race` 竞态检测）。
