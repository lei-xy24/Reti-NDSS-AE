package finmvbaq

import (
	"context"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/broadcast/avwbrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"reflect"
	"testing"
	"time"
)

type mvbaQTestNode struct {
	avw  *avwbrbc.Engine
	coin *coin.Engine
	aba  *pisa.Engine
	mvba *Engine
}

func (h *mvbaQTestNode) HandleClientRequest(bool, []byte) {}
func (h *mvbaQTestNode) HandleRBCMsg(raw []byte)          { h.avw.HandleMsg(raw) }
func (h *mvbaQTestNode) HandleECRBCMsg([]byte)            {}
func (h *mvbaQTestNode) HandleMVBAMsg(raw []byte)         { h.mvba.HandleMsg(raw) }
func (h *mvbaQTestNode) HandleABAMsg(raw []byte)          { h.aba.HandleABAMsg(raw) }
func (h *mvbaQTestNode) HandlePRFMsg(raw []byte)          { h.coin.HandleCoinMsg(raw) }

func TestFINMVBAQAgreementAndDroppedValRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	// Drop VAL (RBC_SEND) from all senders to replica 2 so replica 2 only receives hashes
	// via FINISH / READY and MUST recover the decided progress vector via MVBA_DISTRIBUTE!
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, innerMsg []byte) bool {
		if proto == message.RBC && dst == 2 && src != 2 {
			m, err := message.DeserializeWRBCMessage(innerMsg)
			return err == nil && m.Mtype == message.RBC_SEND
		}
		return false
	})

	nodes := make([]*mvbaQTestNode, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		lg := logging.NewDiscardLogger()
		avw := avwbrbc.NewEngine(int64(i), n, suite[i], tr, lg, false, 0)
		ce := coin.NewEngine(int64(i), n, q, suite[i], tr, lg, false)
		ae := pisa.NewEngine(ctx, int64(i), n, nil, q, suite[i], tr, ce, lg, true)
		mq := NewEngine(ctx, int64(i), n, nil, q, suite[i], tr, avw, ce, ae, lg, false)
		node := &mvbaQTestNode{avw: avw, coin: ce, aba: ae, mvba: mq}
		nodes[i] = node
		net.Register(int64(i), suite[i], node)
	}

	ordered := []int{1, 1, 0, 2}
	proposals := [][]int{
		{2, 2, 1, 2},
		{2, 1, 1, 3},
		{1, 2, 1, 3},
		{2, 2, 0, 3},
	}

	// Simulate asynchronous local catch-up on each node so dynamic Q_e predicate unlocks cleanly.
	for i := 0; i < n; i++ {
		nodes[i].avw.UpdateCurrentProgress([]int{2, 2, 1, 3})
	}

	type res struct {
		idx int
		vec []int
		err error
	}
	ch := make(chan res, n)
	for i := 0; i < n; i++ {
		idx := i
		go func() {
			v, err := nodes[idx].mvba.ProposeAndWait(ctx, 1, idx+n*1, ordered, proposals[idx])
			ch <- res{idx: idx, vec: v, err: err}
		}()
	}

	var ref []int
	for i := 0; i < n; i++ {
		r := <-ch
		if r.err != nil {
			t.Fatalf("replica %d ProposeAndWait failed: %v", r.idx, r.err)
		}
		if !nodes[r.idx].avw.ValidateProposal(1, r.vec) {
			t.Fatalf("replica %d decided vector %v violates Q_e", r.idx, r.vec)
		}
		if ref == nil {
			ref = r.vec
		} else if !reflect.DeepEqual(r.vec, ref) {
			t.Fatalf("FIN-MVBA-Q agreement violated: %v vs %v", ref, r.vec)
		}
	}
}
