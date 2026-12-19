package pisa

import (
	"context"
	"bftlib/src/aba/coin"
	"bftlib/src/communication"
	"bftlib/src/config"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"testing"
	"time"
)

type testABAHarness struct {
	coin *coin.Engine
	aba  *Engine
}

func (h *testABAHarness) HandleClientRequest(bool, []byte) {}
func (h *testABAHarness) HandleRBCMsg([]byte)              {}
func (h *testABAHarness) HandleECRBCMsg([]byte)            {}
func (h *testABAHarness) HandleMVBAMsg([]byte)             {}
func (h *testABAHarness) HandleABAMsg(raw []byte)          { h.aba.HandleABAMsg(raw) }
func (h *testABAHarness) HandlePRFMsg(raw []byte)          { h.coin.HandleCoinMsg(raw) }

func buildABACluster(t *testing.T, ctx context.Context, n int, cfg *config.Config, biasRoundZero bool) (*communication.InMemoryNetwork, []*cryptolib.Crypto, []*testABAHarness) {
	t.Helper()
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)
	nodes := make([]*testABAHarness, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		lg := logging.NewDiscardLogger()
		ce := coin.NewEngine(int64(i), n, q, suite[i], tr, lg, false)
		ae := NewEngine(ctx, int64(i), n, cfg, q, suite[i], tr, ce, lg, biasRoundZero)
		h := &testABAHarness{coin: ce, aba: ae}
		nodes[i] = h
		net.Register(int64(i), suite[i], h)
	}
	return net, suite, nodes
}

func TestPisaHonestAndBiasedValidity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, _, nodes := buildABACluster(t, ctx, 4, nil, true)

	// Case 1: Unanimous 1 -> all decide 1 in round 0.
	for _, h := range nodes {
		h.aba.StartFromRoundZero(1, 1)
	}
	for i, h := range nodes {
		v, err := h.aba.WaitDecide(ctx, 1)
		if err != nil || v != 1 {
			t.Fatalf("instance 1 node %d expected 1, got (%d, %v)", i, v, err)
		}
	}

	// Case 2: Unanimous 0 (never repropose 1) -> all decide 0.
	for _, h := range nodes {
		h.aba.StartFromRoundZero(2, 0)
	}
	for i, h := range nodes {
		v, err := h.aba.WaitDecide(ctx, 2)
		if err != nil || v != 0 {
			t.Fatalf("instance 2 node %d expected 0, got (%d, %v)", i, v, err)
		}
	}

	// Case 3: Biased validity (Theorem E.5): f+1=2 replicas initially propose 1,
	// while the other 2 propose 0 and later repropose 1 -> all MUST decide 1.
	nodes[0].aba.StartFromRoundZero(3, 1)
	nodes[1].aba.StartFromRoundZero(3, 1)
	nodes[2].aba.StartFromRoundZero(3, 0)
	nodes[3].aba.StartFromRoundZero(3, 0)
	nodes[2].aba.StartFromRoundZero(3, 1)
	nodes[3].aba.StartFromRoundZero(3, 1)
	for i, h := range nodes {
		v, err := h.aba.WaitDecide(ctx, 3)
		if err != nil || v != 1 {
			t.Fatalf("instance 3 node %d expected 1 by biased validity, got (%d, %v)", i, v, err)
		}
	}
}

func TestPisaBiasedTerminationAndByzantineAUXSpam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := &config.Config{
		MaliciousNode: true,
		MaliciousMode: 3, // Node 0 (< f=1) flips all ABA votes
	}
	net, suite, nodes := buildABACluster(t, ctx, 4, cfg, true)

	// Audit §1.1 Regression Test: Byzantine node 0 spams 10 duplicate AUX(0, 0) messages in round 0
	// while all 3 honest nodes (1, 2, 3) propose 1. Honest nodes must NOT miscount duplicate AUX votes.
	spamTr := net.TransportFor(0, suite[0])
	spamMsg := message.ReplicaMessage{
		Mtype:    message.ABA_AUX,
		Instance: 10,
		Source:   0,
		Value:    0,
		Maj:      0,
		Round:    0,
	}
	rawSpam, err := spamMsg.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	for k := 0; k < 10; k++ {
		spamTr.Broadcast(message.ABA, rawSpam)
	}

	for i := 0; i < 4; i++ {
		nodes[i].aba.StartFromRoundZero(10, 1)
	}
	for i := 1; i < 4; i++ {
		v, err := nodes[i].aba.WaitDecide(ctx, 10)
		if err != nil || v != 1 {
			t.Fatalf("honest node %d expected decision 1 despite Byzantine mode 3 + AUX spam, got (%d, %v)", i, v, err)
		}
	}

	// PACE Paper Figure 4 Biased Termination Test with 1 crashed replica (node 3 offline):
	// Node 1 proposes 1 (|Q1|=1 < f+1), nodes 0 and 2 initially propose 0 and later repropose 1.
	net2, _, nodes2 := buildABACluster(t, ctx, 4, nil, true)
	net2.SetOffline(3, true)
	nodes2[0].aba.StartFromRoundZero(20, 0)
	nodes2[1].aba.StartFromRoundZero(20, 1)
	nodes2[2].aba.StartFromRoundZero(20, 0)
	time.AfterFunc(10*time.Millisecond, func() {
		nodes2[0].aba.StartFromRoundZero(20, 1)
		nodes2[2].aba.StartFromRoundZero(20, 1)
	})
	first := -1
	for i := 0; i < 3; i++ {
		v, err := nodes2[i].aba.WaitDecide(ctx, 20)
		if err != nil || (v != 0 && v != 1) {
			t.Fatalf("live node %d failed biased termination with 1 crash: (%d, %v)", i, v, err)
		}
		if first == -1 {
			first = v
		} else if v != first {
			t.Fatalf("RABA agreement violated: node 0 decided %d, node %d decided %d", first, i, v)
		}
	}

	// Pure Pillar ABA (biasRoundZero = false) Crash + Split-Input Termination Test:
	net3, _, nodes3 := buildABACluster(t, ctx, 4, nil, false)
	net3.SetOffline(3, true)
	inputs := []int{0, 1, 0}
	for i := 0; i < 3; i++ {
		nodes3[i].aba.StartFromRoundZero(30, inputs[i])
	}
	first3 := -1
	for i := 0; i < 3; i++ {
		v, err := nodes3[i].aba.WaitDecide(ctx, 30)
		if err != nil || (v != 0 && v != 1) {
			t.Fatalf("Pillar live node %d failed to decide with 1 crash: (%d, %v)", i, v, err)
		}
		if first3 == -1 {
			first3 = v
		} else if v != first3 {
			t.Fatalf("Pillar agreement violated: node 0 decided %d, node %d decided %d", first3, i, v)
		}
	}
}
