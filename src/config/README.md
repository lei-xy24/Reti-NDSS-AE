# `src/config` — 集群配置加载与拓扑映射模块

本目录负责解析与校验 `etc/conf.json` 配置文件（`config.go`），并在内存中预构建副本地址、监听端口与模拟拜占庭节点集合的高速索引表。

## 核心功能

- **自动定位项目根目录（`ResolveHomeDir`）**：支持显式 `-home` / `-config` 参数、当前工作目录探测或根据二进制路径反推项目根目录；
- **派生拓扑表初始化（`InitializeDerived`）**：解析 `replicas` 列表生成节点 ID 集合、`id -> host:port` 正反向映射、监听端口表，并根据 `maliciousNode / maliciousMode / maliciousNID` 构建 `IsMalicious` 判定集合，以及规范化 `ngPipelineDepth` 和 `fairnessBeta` 等并行协议参数。
