package mba

import (
	"bytes"
	"context"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
	"testing"
	"time"
)

type mbaTestNode struct {
	coin *coin.Engine
	aba  *pisa.Engine
	mba  *Engine
}

func (h *mbaTestNode) HandleClientRequest(bool, []byte) {}
func (h *mbaTestNode) HandleRBCMsg([]byte)              {}
func (h *mbaTestNode) HandleECRBCMsg([]byte)            {}
func (h *mbaTestNode) HandleMVBAMsg(raw []byte)         { h.mba.HandleMsg(raw) }
func (h *mbaTestNode) HandleABAMsg(raw []byte)          { h.aba.HandleABAMsg(raw) }
func (h *mbaTestNode) HandlePRFMsg(raw []byte)          { h.coin.HandleCoinMsg(raw) }

func TestMBAValiditySplitInputsAndCrash(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const n = 4
	q := quorum.NewParams(n)
	cryptoSuite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	nodes := make([]*mbaTestNode, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), cryptoSuite[i])
		lg := logging.NewDiscardLogger()
		cn := coin.NewEngine(int64(i), n, q, cryptoSuite[i], tr, lg, false)
		pillar := pisa.NewEngine(ctx, int64(i), n, nil, q, cryptoSuite[i], tr, cn, lg, false)
		mb := NewEngine(int64(i), n, message.MVBA, cryptoSuite[i], tr, pillar, lg)
		nd := &mbaTestNode{coin: cn, aba: pillar, mba: mb}
		nodes[i] = nd
		net.Register(int64(i), cryptoSuite[i], nd)
	}

	// 1. Validity: 3 honest nodes propose the same non-⊥ value while node 3 proposes a Byzantine value -> must decide v!
	want := []byte("sq-mba-unanimous-honest-digest")
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			inp := want
			if idx == 3 {
				inp = []byte("byzantine-intrusion-attempt")
			}
			got, isBot, err := nodes[idx].mba.ProposeAndWait(ctx, 1, inp, false)
			if err != nil {
				t.Errorf("case 1 replica %d failed: %v", idx, err)
				return
			}
			if idx < 3 && (isBot || !bytes.Equal(got, want)) {
				t.Errorf("case 1 honest replica %d got (isBot=%v, %q), want %q", idx, isBot, got, want)
			}
		}(i)
	}
	wg.Wait()

	// 2. Split non-⊥ honest inputs (nodes 0,1 propose vA; node 2 proposes vB; node 3 crashed, NO node proposed ⊥!) -> must terminate and agree!
	net.SetOffline(3, true)
	isBots := make([]bool, 3)
	vals := make([][]byte, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			inp := []byte("split-val-A")
			if idx == 2 {
				inp = []byte("split-val-B")
			}
			got, isBot, err := nodes[idx].mba.ProposeAndWait(ctx, 2, inp, false)
			if err != nil {
				t.Errorf("case 2 replica %d failed: %v", idx, err)
				return
			}
			isBots[idx] = isBot
			vals[idx] = got
		}(i)
	}
	wg.Wait()
	for i := 1; i < 3; i++ {
		if isBots[i] != isBots[0] || !bytes.Equal(vals[i], vals[0]) {
			t.Fatalf("case 2 agreement violated between 0 and %d", i)
		}
	}
}
