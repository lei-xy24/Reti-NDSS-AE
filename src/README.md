# `src` — `bftlib` 核心源码目录

本目录包含 `bftlib` 的全部协议原语实现与底层系统支撑模块，采用严格的**自底向上分层、无全局可变状态（Zero Global Mutable State）**设计，使同一进程内可以在内存中同时实例化数十至上百个独立副本进行确定性单元测试与故障注入。

## 模块分层概览

1. **顶层协议编排与 DAG 层**
   - `consensus/`：统一副本状态机 `Replica`、请求批次队列 `RequestQueue`，以及全部 10 种 BFT 协议（`FIN`、`FIN-NG`、`Dumbo`、`sDumbo`、`Dumbo-NG`、`JUMBO`、`Reti-BFT`、`SQ`、`Reti-BFT-Opt`、`Mysticeti-C`）的主状态循环与阶段延迟切分打点。
   - `dag/`：基于有向无环图（DAG）的共识状态机实现（`mysticeti/` 无证书 DAG 引擎与 3 步直接/间接决策器）。
2. **多值共识、信息分发与二元共识层**
   - `mvba/`：5 种异步多值验证拜占庭共识原语（`constmvba`、`finmvbaq`、`ckpsmvba`、`smvba`、`dumbomvba`）。
   - `apid/`：2 种异步可证信息分发原语（`Optimized APID`、`Lazy-Optimized APID`）。
   - `aba/`：公共硬币（`coin`）、有偏/无偏异步二元共识（`pisa`、`hbbft`）与多值拜占庭共识（`mba`）。
3. **广播与可靠协商层**
   - `broadcast/`：10 种数据与控制广播原语（`ecrbc`、`wrbc`、`wbrbc`、`avwbrbc`、`prbc`、`pb`、`qcbroadcast`、`apdb`、`pcbw` 以及 `ra/` 下的 2 种可靠协商原语）。
4. **网络、密码学与基础工具层**
   - `communication/`、`proto/`、`message/`：gRPC 发送池/接收服务、内存仿真测试网与全协议线格式编解码；
   - `cryptolib/`、`quorum/`、`config/`、`logging/`、`utils/`：密码学原语封装、法定人数计数、配置加载、分级日志与并发同步辅助工具。
