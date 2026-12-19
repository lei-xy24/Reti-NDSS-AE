# `src/proto` — gRPC Protobuf 接口定义目录

本目录存放副本节点间 gRPC 通信服务的 Protocol Buffers 接口定义文件及编译生成的 Go 桩代码目录。

## 文件与子目录说明

- **`communication.proto`**：定义 `Send` gRPC 服务与五类异步字节流投递 RPC（`RBCSendByteMsg`、`ECRBCSendByteMsg`、`MVBASendByteMsg`、`ABASendByteMsg`、`PRFSendByteMsg`）及请求投递 RPC（`SendRequest`），所有上层协议消息均序列化为紧凑字节数组通过 `RawMessage` 承载。
- **`proto/`**：存放由 `protoc` 编译生成的 Go 语言数据结构与 gRPC 客户端/服务端桩代码。
