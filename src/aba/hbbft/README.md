# `src/aba/hbbft` — HoneyBadger / MMR 异步二元拜占庭共识

本目录实现了经典的 **MMR / HoneyBadgerBFT 异步二元拜占庭共识（ABA）** 协议（`aba.go`），作为 `Dumbo (19)` 中 `CKPS01 MVBA` 的底层二元裁决引擎。

## 协议机制

- 每个实例按轮次运行 `BVAL`（二元值放大：收到 $f+1$ 同值广播、收到 $2f+1$ 同值纳入 `bin_values`）$\to$ `AUX` $\to$ `CONF` 三阶段投票，并在收齐 $n - f$ 个合法集合后调用 `src/aba/coin` 获取本轮公共硬币比特 $c$；
- 若单轮确认集仅含唯一值 $v$ 且 $v = c$，则在本轮输出决策 $v$ 并向慢节点广播终止消息，否则以该值或硬币值进入下一轮直至全网一致收敛；
- 内置针对 `MaliciousMode`（恒投 `0` 或反转比特）的故障注入钩子与历史轮次内存清理（`ClearEpoch`）。
