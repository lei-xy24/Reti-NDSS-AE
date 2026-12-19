package wrbc

import (
	"bytes"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
	"testing"
	"time"
)

func TestWRBCExternalPredicate(t *testing.T) {
	eng := NewEngine(0, 4, nil, nil, logging.NewDiscardLogger(), false)

	// Invalid vectors: wrong length, < n-f ones, or non-binary entries
	if eng.ValidateProposalVector([]int{1, 1, 1}) {
		t.Fatalf("accepted wrong-length vector")
	}
	if eng.ValidateProposalVector([]int{1, 1, 0, 0}) {
		t.Fatalf("accepted vector with fewer than n-f ones")
	}
	if eng.ValidateProposalVector([]int{1, 1, 1, 2}) {
		t.Fatalf("accepted vector with non-binary value")
	}
	if !eng.ValidateProposalVector([]int{1, 0, 1, 1}) {
		t.Fatalf("rejected syntactically valid vector")
	}

	// Dynamic subset check W_j <= W
	eng.UpdateDelivered(1, []int{1, 1, 1, 0}) // local W has delivered {0, 1, 2}
	if !eng.CheckPredicate(1, []int{1, 1, 1, 0}) {
		t.Fatalf("expected Q([1,1,1,0], [1,1,1,0]) to hold")
	}
	if eng.CheckPredicate(1, []int{1, 0, 1, 1}) {
		t.Fatalf("Q([1,0,1,1], [1,1,1,0]) falsely held before ECRBC_3 delivered")
	}

	// Once ECRBC_3 delivers locally, Q([1,0,1,1], W) holds
	eng.UpdateDelivered(1, []int{1, 1, 1, 1})
	if !eng.CheckPredicate(1, []int{1, 0, 1, 1}) {
		t.Fatalf("expected Q([1,0,1,1], [1,1,1,1]) to hold after ECRBC_3 delivered")
	}
}

type wrbcTestHandler struct {
	eng *Engine
}

func (h *wrbcTestHandler) HandleClientRequest(bool, []byte) {}
func (h *wrbcTestHandler) HandleRBCMsg(raw []byte)          { h.eng.HandleMsg(raw) }
func (h *wrbcTestHandler) HandleECRBCMsg([]byte)            {}
func (h *wrbcTestHandler) HandleMVBAMsg([]byte)             {}
func (h *wrbcTestHandler) HandleABAMsg([]byte)              {}
func (h *wrbcTestHandler) HandlePRFMsg([]byte)              {}

func TestWRBCDelayedPredicateAndDroppedSendTotality(t *testing.T) {
	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	// Drop SEND from sender 0 to node 1 so node 1 must wr-deliver hash h_0 with T_1[0] == nil (Paper Fig 3 lines 35-37).
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, innerMsg []byte) bool {
		if proto == message.RBC && src == 0 && dst == 1 {
			m, err := message.DeserializeWRBCMessage(innerMsg)
			if err == nil && m.Mtype == message.RBC_SEND {
				return true
			}
		}
		return false
	})

	engines := make([]*Engine, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		eng := NewEngine(int64(i), n, suite[i], tr, logging.NewDiscardLogger(), false)
		eng.SetDeliveryHandler(func(epoch int, instanceID int, payload []byte) {
			if epoch == 1 && instanceID == 4 {
				wg.Done()
			}
		})
		engines[i] = eng
		net.Register(int64(i), suite[i], &wrbcTestHandler{eng: eng})
	}

	// Sender 0 broadcasts W_0 = [1, 1, 1, 0] in epoch 1 (instance 4) BEFORE peers satisfy Q(W_0, W).
	proposal := []int{1, 1, 1, 0}
	engines[0].Start(1, 4, proposal)

	// Satisfy Q(W_0, W) asynchronously on all replicas -> event-driven UpdateDelivered + SetEpoch wakes buffered SENDs!
	for i := 0; i < n; i++ {
		engines[i].SetEpoch(1)
		engines[i].UpdateDelivered(1, []int{1, 1, 1, 0})
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("WRBC timed out waiting for 4-node delivery")
	}

	expectedHash := ComputeVectorHash(4, proposal)
	for i := 0; i < n; i++ {
		if !bytes.Equal(engines[i].QueryReq(4), expectedHash) {
			t.Fatalf("node %d committed hash mismatch", i)
		}
	}
	if engines[1].QueryVal(4) != nil {
		t.Fatalf("node 1 had SEND dropped, expected T_1[4] == nil, got %v", engines[1].QueryVal(4))
	}
	if len(engines[2].QueryVal(4)) != n {
		t.Fatalf("node 2 received SEND, expected non-nil T_2[4]")
	}
}
