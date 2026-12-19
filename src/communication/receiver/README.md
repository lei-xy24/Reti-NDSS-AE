# `src/communication/receiver` — gRPC 入站消息监听服务端

本目录实现了单个 BFT 副本的 gRPC 服务端（`receiver.go`），负责绑定 TCP 监听端口并将入站 RPC 消息异步派发给 `consensus.Replica`。

## 核心机制

- 完整实现 `communication.proto` 中定义的 `Send` 服务接口（`SendRequest`、`RBCSendByteMsg`、`ECRBCSendByteMsg`、`MVBASendByteMsg`、`ABASendByteMsg`、`PRFSendByteMsg`）；
- 自动应用 `communication` 包定义的大尺寸帧与 HTTP/2 流控窗口参数，支持可选客户端/副本端口分离模式（`SplitPorts`），并提供两阶段启动（先 `Listen` 确保端口就绪、再 `Serve`）与优雅停机（`GracefulStop`）。
