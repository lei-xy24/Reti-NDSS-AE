# `src/broadcast/pcbw` — 哈希链可证一致广播见证（PCBW）

本目录实现了无签名原子广播协议 **`SQ (25)`（$\text{SQ}_h$）** 的链式数据广播与双级交付原语（`pcbw.go`）。

## 核心机制

- **零公私钥签名链式广播**：每个提议者维护一条按槽位自增的确定性哈希链（新槽位块头绑定前一槽位摘要），仅依赖成对 HMAC 对称认证信道进行广播与见证投票；
- **主交付（Primary Delivery）与次级交付（Secondary Delivery）**：通过对称投票计数分别建立本地可用性与全网可恢复性见证，在收到主交付或次级交付时分别通过 `SetPeerEpochHandler` 与 `SetSecondaryHandler` 回调通知顶层 `SQ` 排序器，并提供缺块拉取能力以确保链前缀连续交付。
