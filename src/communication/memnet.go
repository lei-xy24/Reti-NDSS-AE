package communication

import (
	"bftlib/src/cryptolib"
	"bftlib/src/message"
	"sync"
)

// DropFilter returns true if a message from src to dst of protocol proto should be dropped.
type DropFilter func(src int64, dst int64, proto message.ProtocolType, innerMsg []byte) bool

type memEndpoint struct {
	id      int64
	crypto  *cryptolib.Crypto
	handler ReplicaHandler
	offline bool
}

// InMemoryNetwork connects multiple ReplicaHandler instances inside a single process
// with real pairwise HMAC wrapping, enabling fast deterministic multi-node tests.
type InMemoryNetwork struct {
	mu        sync.RWMutex
	endpoints map[int64]*memEndpoint
	nodeOrder []int64
	filter    DropFilter
}

func NewInMemoryNetwork(n int) *InMemoryNetwork {
	order := make([]int64, n)
	for i := 0; i < n; i++ {
		order[i] = int64(i)
	}
	return &InMemoryNetwork{
		endpoints: make(map[int64]*memEndpoint, n),
		nodeOrder: order,
	}
}

func (net *InMemoryNetwork) Register(id int64, crypto *cryptolib.Crypto, handler ReplicaHandler) {
	net.mu.Lock()
	defer net.mu.Unlock()
	net.endpoints[id] = &memEndpoint{
		id:      id,
		crypto:  crypto,
		handler: handler,
	}
}

func (net *InMemoryNetwork) SetOffline(id int64, offline bool) {
	net.mu.Lock()
	defer net.mu.Unlock()
	if ep, ok := net.endpoints[id]; ok {
		ep.offline = offline
	}
}

func (net *InMemoryNetwork) SetDropFilter(f DropFilter) {
	net.mu.Lock()
	defer net.mu.Unlock()
	net.filter = f
}

func (net *InMemoryNetwork) TransportFor(id int64, crypto *cryptolib.Crypto) Transport {
	return &memTransport{
		net:    net,
		srcID:  id,
		crypto: crypto,
	}
}

type memTransport struct {
	net    *InMemoryNetwork
	srcID  int64
	crypto *cryptolib.Crypto
}

func (t *memTransport) deliverSigned(dst int64, proto message.ProtocolType, innerMsg []byte) {
	t.net.mu.RLock()
	srcEp := t.net.endpoints[t.srcID]
	dstEp := t.net.endpoints[dst]
	filter := t.net.filter
	offline := srcEp == nil || srcEp.offline || dstEp == nil || dstEp.offline
	var h ReplicaHandler
	if !offline {
		h = dstEp.handler
	}
	t.net.mu.RUnlock()

	if offline {
		return
	}
	if filter != nil && filter(t.srcID, dst, proto, innerMsg) {
		return
	}
	raw, err := message.WrapWithMAC(t.crypto, dst, innerMsg)
	if err != nil {
		return
	}
	go func() {
		switch proto {
		case message.RBC:
			h.HandleRBCMsg(raw)
		case message.ECRBC:
			h.HandleECRBCMsg(raw)
		case message.MVBA:
			h.HandleMVBAMsg(raw)
		case message.ABA:
			h.HandleABAMsg(raw)
		}
	}()
}

func (t *memTransport) Broadcast(proto message.ProtocolType, innerMsg []byte) {
	t.net.mu.RLock()
	order := append([]int64(nil), t.net.nodeOrder...)
	t.net.mu.RUnlock()
	for _, dst := range order {
		t.deliverSigned(dst, proto, innerMsg)
	}
}

func (t *memTransport) SendTo(dest int64, proto message.ProtocolType, innerMsg []byte) {
	t.deliverSigned(dest, proto, innerMsg)
}

func (t *memTransport) Scatter(proto message.ProtocolType, perNodeInnerMsgs [][]byte) {
	t.net.mu.RLock()
	order := append([]int64(nil), t.net.nodeOrder...)
	t.net.mu.RUnlock()
	for idx, dst := range order {
		if idx < len(perNodeInnerMsgs) {
			t.deliverSigned(dst, proto, perNodeInnerMsgs[idx])
		}
	}
}

func (t *memTransport) BroadcastCoin(coinMsg []byte) {
	t.net.mu.RLock()
	srcEp := t.net.endpoints[t.srcID]
	srcOffline := srcEp == nil || srcEp.offline
	order := append([]int64(nil), t.net.nodeOrder...)
	t.net.mu.RUnlock()
	if srcOffline {
		return
	}

	cp := make([]byte, len(coinMsg))
	copy(cp, coinMsg)
	for _, dst := range order {
		t.net.mu.RLock()
		dstEp := t.net.endpoints[dst]
		dstOffline := dstEp == nil || dstEp.offline
		var h ReplicaHandler
		if !dstOffline {
			h = dstEp.handler
		}
		t.net.mu.RUnlock()
		if dstOffline {
			continue
		}
		go h.HandlePRFMsg(cp)
	}
}

func (t *memTransport) Close() {}

// IsInMemoryTransport reports whether t is an in-process simulated memory transport.
func IsInMemoryTransport(t Transport) bool {
	if t == nil {
		return false
	}
	_, ok := t.(*memTransport)
	return ok
}
