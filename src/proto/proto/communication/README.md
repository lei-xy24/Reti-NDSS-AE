# `src/proto/proto/communication` — gRPC 通信桩代码包

本目录包含由 `protoc`（`protoc-gen-go` 与 `protoc-gen-go-grpc`）根据 `src/proto/communication.proto` 自动生成的 `communication.pb.go`，提供 `RawMessage`、`Request`、`Empty` 消息类型以及 `SendClient` / `SendServer` gRPC 接口绑定，供 `src/communication/sender` 和 `src/communication/receiver` 直接调用。
