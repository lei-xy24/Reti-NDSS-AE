# `src/logging` — 分级文件日志与评测指标输出模块

本目录实现了副本运行期的多通道分级文件日志器（`log.go`），为线上排障与自动化性能解析（`bench/parse_and_plot.py`）提供结构化输出。

## 四类日志通道

当启用文件日志时，每个副本会在 `<HomeDir>/var/log/<ReplicaID>/` 下按日期创建独立的四类日志文件：

1. **`*_Normal.log`**：协议轮次推进与关键提交摘要日志（仅在 `verbose = true` 时输出，已剔除所有高频投票冗余刷屏）；
2. **`*_Eva.log`**：标准化性能评测数据行，每完成一轮非空提交记录一行 `f batchSize throughput tps latencyMs txSize outputBlocks`；
3. **`*_Breakdown.log`**：零额外实验开销的**协议子阶段耗时切分日志**（例如 `FIN` 的 `RBC1:RBC2:RABA`、`Reti-BFT-Opt` 的 `Transmission:RA:RABA`、`JUMBO` 的 `Transmission:APDB_PD:sMVBA:APDB_RC`、`Mysticeti-C` 的 `DAGDisseminate:CertPattern:CommitOrder`）；
4. **`*_Error.log`**：异常、验签失败或反序列化错误告警日志（正常无故障压测下该文件不会产生，用于自动化测试零错误校验）。

此外提供零磁盘 I/O 的 `NewDiscardLogger()`，供大规模内存单元测试高速运行使用。
