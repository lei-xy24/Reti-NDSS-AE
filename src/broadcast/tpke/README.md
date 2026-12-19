# `src/broadcast/tpke` — Baek-Zheng 门限解密份额交换引擎

本目录实现了 `Dumbo`（CCS '20 §8.1）与 `sDumbo`（NDSS '22 Appendix A）从 `ACS` 转换为完整原子广播（Atomic Broadcast）所需的 `DEC(ep, j, i, e_{j,i})` 门限解密份额广播、早到份额缓存、逐份额双线性配对校验及 $(f+1, n)$ 拉格朗日插值合并解密流程。
