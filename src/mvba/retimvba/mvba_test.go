package retimvba

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"testing"
	"time"
)

type retiMVBATestNode struct {
	lowCoin  *coin.Engine
	highCoin *coin.Engine
	aba      *pisa.Engine
	mvba     *Engine
}

func (h *retiMVBATestNode) HandleClientRequest(bool, []byte) {}
func (h *retiMVBATestNode) HandleRBCMsg([]byte)              {}
func (h *retiMVBATestNode) HandleECRBCMsg([]byte)            {}
func (h *retiMVBATestNode) HandleMVBAMsg(raw []byte)         { h.mvba.HandleMsg(raw) }
func (h *retiMVBATestNode) HandleABAMsg(raw []byte)          { h.aba.HandleABAMsg(raw) }
func (h *retiMVBATestNode) HandlePRFMsg(raw []byte) {
	h.lowCoin.HandleCoinMsg(raw)
	h.highCoin.HandleCoinMsg(raw)
}

func buildTestCluster(ctx context.Context, n int) (*communication.InMemoryNetwork, []*cryptolib.Crypto, []*retiMVBATestNode) {
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)
	nodes := make([]*retiMVBATestNode, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		lg := logging.NewDiscardLogger()
		lc := coin.NewEngine(int64(i), n, q, suite[i], tr, lg, false)
		hc := coin.NewHighThresholdEngine(int64(i), n, q, suite[i].HighPRF(), tr, lg, false)
		ae := pisa.NewEngine(ctx, int64(i), n, nil, q, suite[i], tr, lc, lg, false)
		me := NewEngine(ctx, int64(i), n, q, suite[i], tr, hc, ae, lg, false)
		node := &retiMVBATestNode{lowCoin: lc, highCoin: hc, aba: ae, mvba: me}
		nodes[i] = node
		net.Register(int64(i), suite[i], node)
	}
	return net, suite, nodes
}

func TestRetiMVBAAgreementAndCrashTolerance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const n = 7 // f = 2
	net, _, nodes := buildTestCluster(ctx, n)
	// Crash f = 2 replicas (5 and 6) so Election() sometimes picks silent/crashed leaders and iterates!
	net.SetOffline(5, true)
	net.SetOffline(6, true)

	for ep := 1; ep <= 8; ep++ {
		type res struct {
			id  int
			val []byte
			err error
		}
		ch := make(chan res, 5)
		for i := 0; i < 5; i++ {
			id := i
			proposal := []byte(fmt.Sprintf("epoch-%d-proposal-from-%d", ep, id))
			go func() {
				v, err := nodes[id].mvba.ProposeAndWait(ctx, ep, proposal, func(b []byte) bool {
					return bytes.HasPrefix(b, []byte(fmt.Sprintf("epoch-%d-", ep)))
				})
				ch <- res{id: id, val: v, err: err}
			}()
		}

		var ref []byte
		for k := 0; k < 5; k++ {
			r := <-ch
			if r.err != nil {
				t.Fatalf("epoch %d replica %d error: %v", ep, r.id, r.err)
			}
			if ref == nil {
				ref = r.val
			} else if !bytes.Equal(ref, r.val) {
				t.Fatalf("epoch %d agreement violated: %q vs %q", ep, string(ref), string(r.val))
			}
		}
		if ep > 3 {
			for i := 0; i < 5; i++ {
				nodes[i].mvba.ClearEpoch(ep - 3)
			}
		}
	}
}

func TestRetiMVBATrickyEquivocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const n = 4 // f = 1; replica 3 is Byzantine and equivocates across epochs
	net, suite, nodes := buildTestCluster(ctx, n)
	net.SetOffline(3, true) // Prevent honest engine on 3 from running; inject raw conflicting signed SENDs

	for ep := 1; ep <= 10; ep++ {
		// Byzantine node 3 sends vA to replica 0 ONLY (tricky equivocation!) and vB to replica 1 ONLY!
		vA := []byte(fmt.Sprintf("ep-%d-byz-A", ep))
		vB := []byte(fmt.Sprintf("ep-%d-byz-B", ep))
		hA := cryptolib.GenHash(vA)
		hB := cryptolib.GenHash(vB)
		sigA := suite[3].ECDSA().Sign(formatSigPayload(ep, 3, hA))
		sigB := suite[3].ECDSA().Sign(formatSigPayload(ep, 3, hB))

		tr3 := communication.NewInMemoryNetwork(1) // unused dummy; send directly viaWrapWithMAC
		_ = tr3
		mA := WireMessage{Mtype: message.RETI_MVBA_SEND, Epoch: ep, Source: 3, Dealer: 3, HasVal: true, Value: vA, Hash: hA, Sig: sigA}
		mB := WireMessage{Mtype: message.RETI_MVBA_SEND, Epoch: ep, Source: 3, Dealer: 3, HasVal: true, Value: vB, Hash: hB, Sig: sigB}
		rawInnerA, _ := mA.Serialize()
		rawInnerB, _ := mB.Serialize()
		envA0, _ := message.WrapWithMAC(suite[3], 0, rawInnerA)
		envB1, _ := message.WrapWithMAC(suite[3], 1, rawInnerB)
		nodes[0].HandleMVBAMsg(envA0)
		nodes[1].HandleMVBAMsg(envB1)

		type res struct {
			id  int
			val []byte
			err error
		}
		ch := make(chan res, 3)
		for i := 0; i < 3; i++ {
			id := i
			prop := []byte(fmt.Sprintf("ep-%d-honest-%d", ep, id))
			go func() {
				v, err := nodes[id].mvba.ProposeAndWait(ctx, ep, prop, func(b []byte) bool {
					return len(b) > 0
				})
				ch <- res{id: id, val: v, err: err}
			}()
		}

		var ref []byte
		for k := 0; k < 3; k++ {
			r := <-ch
			if r.err != nil {
				t.Fatalf("ep %d replica %d failed under tricky equivocation: %v", ep, r.id, r.err)
			}
			if ref == nil {
				ref = r.val
			} else if !bytes.Equal(ref, r.val) {
				t.Fatalf("ep %d agreement violated under tricky equivocation: %q vs %q", ep, string(ref), string(r.val))
			}
		}
	}
}
