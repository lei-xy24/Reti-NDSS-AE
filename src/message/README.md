# `src/message` — 全协议网络线格式定义与序列化层

本目录集中定义了 `bftlib` 全部协议在网络上传输的消息结构体、类型枚举、成对认证信封以及确定性序列化/反序列化函数。

## 核心文件说明

- **`def.go`**：定义底层五大信道枚举 `ProtocolType`（`RBC`、`ECRBC`、`MVBA`、`ABA`、`PRF`）与涵盖全部协议阶段的统一消息类型标识 `TypeOfMessage`。
- **`message.go`**：实现外层成对认证信封 `MessageWithSignature`（携带发送者 ID 与成对 HMAC 标签）、交易批次打包解包（`SerializeBatch` / `DeserializeBatch`），以及 `FIN` / `FIN-NG` / 通用 RBC / ABA / 公共硬币的基础消息结构与 MsgPack 编解码。
- **`dumbo_msg.go`**：`Dumbo`、`sDumbo`、`Dumbo-NG` 与 `JUMBO` 家族的线格式定义（包括 `PRBC`、`PB`、`CallHelp/Help`、`CKPS01`、`sMVBA`、`APDB` 以及链式 `QCBroadcast` 与 48B 跨链聚合证明结构）。
- **`reti_msg.go`**：`Reti-BFT (24)` 与 `Reti-BFT-Opt (26)` 的线格式定义（涵盖 `Optimized / Lazy-Optimized APID`、`FORWARD` / `FORWARD-HDR`、`CT-RA` 与 `Opt-CT-RA` 零反射平坦二进制消息帧）。
- **`sq_msg.go`**：无签名原子广播协议 `SQ`（$\text{SQ}_h$）的 `PCBW` 链块、对称投票、`Exchange` 与 `MR17 MBA` 消息定义。
- **`mysticeti_msg.go`**：`Mysticeti-C` 的无证书签名 DAG 区块线格式（`MysticetiWireBlock`）与紧凑二进制缺块同步帧（`BLOCK`、`SYNC_REQ`、`SYNC_RESP`）编解码。
