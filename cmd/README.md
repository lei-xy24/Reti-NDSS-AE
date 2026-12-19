# `cmd` — 可执行程序入口目录

本目录存放 `bftlib` 的命令行可执行程序入口，按照标准 Go 工程布局将命令行参数解析、进程生命周期管理与 `src/` 下的核心协议逻辑解耦。

## 子目录说明

| 子目录 | 编译产物 | 功能概述 |
| :--- | :--- | :--- |
| `keygen/` | `keygen` | 可信分发者（Trusted Dealer）离线密钥生成工具，一次性生成所有协议所需的 5 套密码学密钥。 |
| `server/` | `server` | BFT 共识副本守护进程入口，支持常驻服务模式与内置确定性高吞吐基准压测（Benchmark Feeder）模式。 |

## 编译方式

```bash
# 本地平台编译
go build -o bin/keygen ./cmd/keygen
go build -o bin/server ./cmd/server

# 交叉编译至 Linux x86_64（用于云服务器集群部署）
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin_linux/server ./cmd/server
```
