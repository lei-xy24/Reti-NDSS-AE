package communication

import "bftlib/src/message"

// Transport abstracts replica-to-replica message delivery so protocol engines
// work identically over gRPC sockets and deterministic in-memory test networks.
type Transport interface {
	Broadcast(proto message.ProtocolType, innerMsg []byte)
	SendTo(dest int64, proto message.ProtocolType, innerMsg []byte)
	Scatter(proto message.ProtocolType, perNodeInnerMsgs [][]byte)
	BroadcastCoin(coinMsg []byte)
	Close()
}

// ReplicaHandler receives inbound client and peer protocol messages.
type ReplicaHandler interface {
	HandleClientRequest(isBatch bool, payload []byte)
	HandleRBCMsg(raw []byte)
	HandleECRBCMsg(raw []byte)
	HandleMVBAMsg(raw []byte)
	HandleABAMsg(raw []byte)
	HandlePRFMsg(raw []byte)
}
