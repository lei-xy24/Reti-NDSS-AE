# `src/broadcast/avwbrbc` — 带进度验证的多实例向量弱可靠广播

本目录实现了 **`FIN-NG (18)`** 控制面 `FIN-MVBA-Q` 所使用的**异步验证等待型可靠广播（Asynchronous Validated Waiting Broadcast, `avwbrbc.go`）**。

## 核心职责

- 在无数字签名假设下，每个节点在本轮 MVBA 开始时广播其本地已连续完成的 `wBRBC` 槽位高度向量 $V_i = [s_1, \dots, s_n]$；
- 接收端异步监听本地数据面进度回调（`UpdateCurrentProgress`）：只有当本机数据面 `current` 已追平或超过 $V_i$ 中声明的各链槽位高度（满足外部可用性谓词）时，才对该提案向量发送 `ECHO / READY`；
- 收齐 $2f + 1$ 个匹配 `READY` 后向上层 `FIN-MVBA-Q` 交付向量哈希承诺（及本地匹配的向量原像），同时支持公平性速率控制参数 `fairnessBeta`。
