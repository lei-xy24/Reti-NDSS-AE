# `src/communication` — 网络传输抽象与内存故障注入测试网

本目录将所有上层共识协议与具体底层网络套接字解耦，通过统一的 `Transport` 发送接口与 `ReplicaHandler` 接收回调接口，同时支持跨洲广域网 gRPC 部署与单进程确定性内存网络仿真。

## 文件与子目录说明

- **`transport.go`**：定义统一的五信道（`RBC`、`ECRBC`、`MVBA`、`ABA`、`PRF`）点对点与广播接口 `Transport`、入站消息回调接口 `ReplicaHandler`，以及面向百兆级大块高吞吐跨洋传输调优的 gRPC 窗口与最大帧常量（`64 MiB` 帧上限、大流控窗口与高并发流）。
- **`pool.go`**：线程安全的目标地址 gRPC 长连接池，为高吞吐数据面与低延迟控制面建立独立 TCP 连接（消除大块传输对小控制包的队头阻塞 Head-of-Line Blocking）。
- **`memnet.go`**：纯内存异步仿真网络 `InMemoryNetwork`，支持动态将任意节点置为离线崩溃（`SetOffline`）以及按 `(src, dst, protocol, payload)` 自定义消息丢包/拦截过滤器（`SetDropFilter`），驱动全库毫秒级单元测试。
- **`receiver/`**：gRPC 服务端监听器实现。
- **`sender/`**：带成对 HMAC 签名封装与有界并发发送队列的 gRPC 客户端传输器实现。
