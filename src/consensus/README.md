# `src/consensus` — 顶层共识状态机与全协议编排层

本目录是 `bftlib` 的顶层核心模块，封装了单个副本节点的完整生命周期管理、客户端/压测交易队列、网络消息分发路由，以及全部 **11 种 BFT 共识协议** 的主状态循环与阶段延迟切分（`Breakdown.log`）打点。

## 核心文件说明

### 基础框架与请求队列
- **`replica.go`**：定义 `Replica` 核心结构体与 `ConsensusType` 枚举（`17..22, 24..28`），负责按协议装配底层广播/APID/RA/ABA/MVBA/DAG 子引擎、管理启动与优雅关闭（`Start` / `Stop`）、路由五类底层信道消息（`HandleRBCMsg`、`HandleECRBCMsg`、`HandleMVBAMsg`、`HandleABAMsg`、`HandlePRFMsg`），并统一计算零时钟偏置延迟与吞吐指标写入 `Eva.log`。
- **`queue.go`**：线程安全的本地交易缓冲队列 `RequestQueue`，支持阻塞按批弹出（`WaitAndPopBatch`）与零拷贝压测批量注入（`AppendBatchOwned`）。

### 串行异步公共子集（Serial ACS）协议实现
- **`fin.go`**：**FIN (`17`)** — 基于纠删码 `ECRBC` 数据广播与无签名常数轮 `Const-MVBA` 的串行 ACS 协议。
- **`dumbo.go`**：**Dumbo (`19`, Dumbo2)** — 基于 `PRBC`（`ECRBC` + BLS 可用性证书）与 `CKPS01 MVBA`（一致广播 + 提交广播 + `HBBFT ABA`）的串行 ACS 协议。
- **`sdumbo.go`**：**sDumbo (`20`, Speeding Dumbo)** — 基于单链可证广播 `PB`、高速 `sMVBA` 与 Reed-Solomon/Merkle 缺块互助恢复（`CallHelp/Help`）的串行 ACS 协议。

### 并行流水线与无证书 DAG 协议实现
- **`finng.go`**：**FIN-NG (`18`)** — 广播与共识彻底解耦的无签名并行多链协议，后台并发运行多槽 `wBRBC` + 按需 `Pull`，前台循环运行 $1/2$-quality `FIN-MVBA-Q` 切割全网槽位前沿。
- **`dumbong.go`**：**Dumbo-NG (`21`)** — 后台运行链式 `QCBroadcast` 持续产出槽位 QC，前台运行 `sMVBA` 打包提交各链最新 QC 高度。
- **`jumbo.go`**：**JUMBO (`22`)** — 结合链式 `QCBroadcast`、跨链 48 字节二次聚合 QC 压缩与 `Dumbo-MVBA`（`APDB` 分发重构 + `sMVBA`）的大规模异步并行 BFT 协议。
- **`retibft.go`**：**Reti-BFT (`24`)** — 初版并行多提议者 Reti-BFT，结合即时纠删码 `Optimized APID`、`CT-RA`、`Pisa RABA` 与跨槽区间 `[W[k], le]` 链式恢复。
- **`retibft_opt.go`**：**Reti-BFT-Opt (`26`)** — 优化版 Reti-BFT，采用乐观无分片快路径 `Lazy Optimized APID`、`Opt-CT-RA` 与单硬币确定性派生 $m = 4$ 多主并行恢复，常态路径数据面通信常数降至 `1.0×`。
- **`retibft_fast.go`**：**Reti-BFT-Fast (`28`)** — 零 RS 快路径与跨洲流控协同版 Reti-BFT，在 `SHA256` 承诺免除常态纠删码计算的基础上，协同集成有界在途流水窗口 $W_{\text{pipe}}$ + 双 TCP 通道隔离、$D$ 槽跨洲排空缓冲 + 缺块宽限期防抖，以及硬币置乱公平选主 + 自适应安全前缀上界 `retiSafeCap`。
- **`sq.go`**：**SQ (`25`, $\text{SQ}_h$)** — 纯哈希与对称 MAC 驱动的无签名原子广播协议，结合哈希链 `PCBW`、低门限选举、`Exchange` 与多值共识 `MR17 MBA`。
- **`mysticeti.go`**：**Mysticeti-C (`27`)** — 部分同步无证书 DAG 共识循环，驱动 `src/dag/mysticeti` 按轮持续构建签名区块、自适应活性超时等待主槽位并按序交付因果子图。

### 端到端测试套件
- **`consensus_test.go` / `finng_test.go` / `dumbo_test.go` / `sdumbo_test.go` / `dumbong_test.go` / `jumbo_test.go` / `reti_test.go` / `retibft_opt_test.go` / `retibft_fast_test.go` / `sq_test.go`**：各协议在正常路径、节点崩溃及拜占庭投票/丢包攻击下的安全性、活性与历史状态垃圾回收测试。
- **`breakdown_test.go`**：校验全部 11 种协议的 `Breakdown.log` 阶段切分头、数值完整性、`Eva.log` 输出与干净日志约束。
- **`scale_f10_test.go`**：在 `f = 10, n = 31` 规模下对全部 11 种协议执行含崩溃节点的跨轮次一致性回归测试。
