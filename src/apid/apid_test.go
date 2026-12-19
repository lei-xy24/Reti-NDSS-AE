package apid

import (
	"bytes"
	"context"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/broadcast/ra"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/ecdsa"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
	"testing"
	"time"
)

type apidTestNode struct {
	coin *coin.Engine
	aba  *pisa.Engine
	ct   *ra.CTEngine
	opt  *OptimizedEngine
}

func (h *apidTestNode) HandleClientRequest(bool, []byte) {}
func (h *apidTestNode) HandleRBCMsg(raw []byte) {
	if h.ct != nil {
		h.ct.HandleMsg(raw)
	}
}
func (h *apidTestNode) HandleECRBCMsg(raw []byte) {
	if h.opt != nil {
		h.opt.HandleMsg(raw)
	}
}
func (h *apidTestNode) HandleMVBAMsg([]byte) {}
func (h *apidTestNode) HandleABAMsg(raw []byte) {
	if h.aba != nil {
		h.aba.HandleABAMsg(raw)
	}
}
func (h *apidTestNode) HandlePRFMsg(raw []byte) {
	if h.coin != nil {
		h.coin.HandleCoinMsg(raw)
	}
}

func setupOptimizedCluster(ctx context.Context, n int) ([]*apidTestNode, []*cryptolib.Crypto, *communication.InMemoryNetwork) {
	q := quorum.NewParams(n)
	cryptoSuite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)
	nodes := make([]*apidTestNode, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), cryptoSuite[i])
		lg := logging.NewDiscardLogger()
		cn := coin.NewEngine(int64(i), n, q, cryptoSuite[i], tr, lg, false)
		raba := pisa.NewEngine(ctx, int64(i), n, nil, q, cryptoSuite[i], tr, cn, lg, true)
		ct := ra.NewCTEngine(int64(i), n, message.RBC, cryptoSuite[i], tr, lg)
		opt := NewOptimizedEngine(int64(i), n, message.ECRBC, cryptoSuite[i], tr, ct, raba, lg)
		nd := &apidTestNode{coin: cn, aba: raba, ct: ct, opt: opt}
		nodes[i] = nd
		net.Register(int64(i), cryptoSuite[i], nd)
	}
	return nodes, cryptoSuite, net
}

func TestOptimizedAPIDMultiSlotBundleAndEquivocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const n = 4
	const f = 1
	nodes, cryptoSuite, net := setupOptimizedCluster(ctx, n)

	// 1. Multi-slot bundle recovery [1..3] from honest dealer 1, even when node 2 missed slot 3's SEND and node 3 is offline.
	net.SetOffline(3, true)
	slots := [][]byte{
		[]byte("opt-apid-block-1"),
		[]byte("opt-apid-block-2-medium-payload"),
		[]byte("opt-apid-block-3-tail"),
	}
	for sIdx, blk := range slots {
		slotNum := sIdx + 1
		if slotNum == 3 {
			net.SetDropFilter(func(src, dst int64, proto message.ProtocolType, _ []byte) bool {
				return src == 1 && dst == 2 && proto == message.ECRBC
			})
		}
		nodes[1].opt.Disperse(slotNum, blk)
		time.Sleep(15 * time.Millisecond)
		net.SetDropFilter(nil)
	}

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			got, isBot, err := nodes[idx].opt.RecoverBundle(ctx, 100, 1, 1, 3, 100*n+1)
			if err != nil || isBot || len(got) != 3 {
				t.Errorf("replica %d RecoverBundle failed: isBot=%v, len=%d, err=%v", idx, isBot, len(got), err)
				return
			}
			for s := 0; s < 3; s++ {
				if !bytes.Equal(got[s], slots[s]) {
					t.Errorf("replica %d slot %d got %q, want %q", idx, s, got[s], slots[s])
				}
			}
		}(i)
	}
	wg.Wait()

	// 2. Equivocation at historical slot 1 inside bundle [1..2] by Byzantine dealer 3 -> must terminate and agree on ⊥!
	net.SetOffline(3, false)
	tr3 := net.TransportFor(3, cryptoSuite[3])
	sendOpt := func(dst int64, slot int, val []byte) {
		shards, _ := ecrbc.ErasureEncoding(val, f+1, n)
		root, _ := cryptolib.BuildMerkleTree(shards)
		sig := cryptoSuite[3].ECDSA().Sign(ecdsa.FormatAPIDMsg(optSigDomain, 3, slot, root))
		m := message.APIDMessage{Mtype: message.APID_OPT_SEND, Epoch: slot, Source: 3, Dealer: 3, Digest: root, Value: val, Sig: sig}
		raw, _ := m.Serialize()
		tr3.SendTo(dst, message.ECRBC, raw)
	}
	// Dealer 3 equivocates in slot 1 (v1A to 0,1; v1B to 2) and sends identical slot 2 to all 0,1,2!
	sendOpt(0, 1, []byte("byz-slot1-A"))
	sendOpt(1, 1, []byte("byz-slot1-A"))
	sendOpt(2, 1, []byte("byz-slot1-B"))
	for dst := int64(0); dst < 3; dst++ {
		sendOpt(dst, 2, []byte("byz-slot2-same"))
	}
	time.Sleep(20 * time.Millisecond)
	net.SetOffline(3, true)

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, isBot, err := nodes[idx].opt.RecoverBundle(ctx, 200, 3, 1, 2, 200*n+3)
			if err != nil || !isBot {
				t.Errorf("replica %d expected ⊥ on historical slot equivocation, got isBot=%v, err=%v", idx, isBot, err)
			}
		}(i)
	}
	wg.Wait()
}
