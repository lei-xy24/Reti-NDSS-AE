# `cmd/server` — BFT 副本节点守护进程与内置压测驱动

本目录实现了单个 BFT 共识副本的启动入口（`main.go`），负责系统资源初始化、按协议按需加载密钥、绑定 gRPC 服务端口、启动 `consensus.Replica` 状态机，并在压测模式下驱动零额外 CPU 开销的确定性交易注入。

## 核心职责

1. **系统文件描述符调优（`raiseFileDescriptorLimit`）**：自动将当前进程的 `RLIMIT_NOFILE` 提升至 `65535`，保障在 $n = 241$ 等大规模全连接 gRPC 并发流下不会触发句柄耗尽。
2. **按协议按需加载密钥（`LoadReplicaCryptoSelective`）**：仅在 `Dumbo / sDumbo / Dumbo-NG / JUMBO` 时加载 BLS12-381 密钥，仅在 `Reti-* / Mysticeti-C` 时加载 ECDSA / 高门限 PRF 密钥，大幅降低百节点级进程启动耗时与内存占用。
3. **零拷贝确定性压测流注入器（`runBenchmarkFeeder`）**：
   - 在正式计时前按 `nodeID` 确定性随机种子预构造 8 个不可压缩伪随机交易批次环形池（`buildDeterministicTxPool`），确保不同协议在同一集群上处理完全一致的字节流，且测量期间交易生成占用的 CPU 接近 `0%`；
   - 启动时调用 `transport.WarmupPeers` 预热全网 $n$ 条跨洋 gRPC TCP 连接；
   - 支持 `-bench-start-unix-ms` 全局 UTC 毫秒屏障同步发车，水位低于 `2 * batchSize` 时自动续填，达到 `-bench-target-epochs` 后保持 `-bench-grace-ms` 宽限窗口协助慢节点收尾，随后自动优雅停机。

## 常用命令行参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-home` | 自动探测 | 包含 `etc/conf.json` 与 `etc/*_key` 的项目根目录 |
| `-config` | `<home>/etc/conf.json` | 显式指定配置文件路径 |
| `-bench-target-epochs` | `0`（常驻） | `> 0` 时启用压测模式，提交满指定轮次后自动停机 |
| `-bench-start-unix-ms` | `0`（立即） | 跨主机同步注入负载的起始 UTC 毫秒时间戳 |
| `-bench-grace-ms` | `4000` | 达标后继续参与协议转发的宽限期（毫秒） |
| `-bench-max-sec` | `300` | 压测模式下的硬超时保护秒数 |
