package wbrbc

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"testing"
	"time"
)

type wbrbcTestHandler struct {
	eng *Engine
}

func (h *wbrbcTestHandler) HandleClientRequest(bool, []byte) {}
func (h *wbrbcTestHandler) HandleRBCMsg([]byte)              {}
func (h *wbrbcTestHandler) HandleECRBCMsg(raw []byte)        { h.eng.HandleMsg(raw) }
func (h *wbrbcTestHandler) HandleMVBAMsg([]byte)             {}
func (h *wbrbcTestHandler) HandleABAMsg([]byte)              {}
func (h *wbrbcTestHandler) HandlePRFMsg([]byte)              {}

func TestWBRBCMultiShotAndAdaptiveRSPull(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	// Drop all RBC_SEND packets from sender 0 to replica 1:
	// Replica 1 only gets hash digests via ECHO/READY and MUST pull missing payloads via RS+Merkle shards.
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, innerMsg []byte) bool {
		if proto == message.ECRBC && src == 0 && dst == 1 {
			m, err := message.DeserializeWBRBCMessage(innerMsg)
			return err == nil && m.Mtype == message.RBC_SEND
		}
		return false
	})

	engines := make([]*Engine, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		eng := NewEngine(int64(i), n, suite[i], tr, logging.NewDiscardLogger(), false, 0)
		engines[i] = eng
		net.Register(int64(i), suite[i], &wbrbcTestHandler{eng: eng})
	}

	for s := 1; s <= 3; s++ {
		want := []byte(fmt.Sprintf("finng-slot-%d-payload-\x00\xff", s))
		if err := engines[0].BroadcastSlotAndWait(ctx, s, want); err != nil {
			t.Fatalf("BroadcastSlotAndWait(slot=%d) failed: %v", s, err)
		}
		for i := 0; i < n; i++ {
			got, err := engines[i].WaitOrPullPayload(ctx, 0, s)
			if err != nil {
				t.Fatalf("replica %d WaitOrPullPayload(0, %d) failed: %v", i, s, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("replica %d slot %d payload mismatch: got %x, want %x", i, s, got, want)
			}
		}
	}

	for i := 0; i < n; i++ {
		cur := engines[i].CurrentVector()
		if cur[0] != 3 {
			t.Fatalf("replica %d expected current[0]=3, got %v", i, cur)
		}
	}
}

func TestWBRBCFairnessSpeedLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	engines := make([]*Engine, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		eng := NewEngine(int64(i), n, suite[i], tr, logging.NewDiscardLogger(), false, 0.5)
		engines[i] = eng
		net.Register(int64(i), suite[i], &wbrbcTestHandler{eng: eng})
	}

	// Slot 1 from sender 0 always succeeds because delta_0 == 0 initially.
	if err := engines[0].BroadcastSlotAndWait(ctx, 1, []byte("slot-1")); err != nil {
		t.Fatal(err)
	}

	// Sender 0 immediately fires Slot 2 while all other senders are still at 0 (delta_{(f+1)} = 0):
	// With beta=0.5, 0.5 * 1 >= 0 holds, so honest peers buffer Slot 2 until other senders advance!
	engines[0].StartSlot(2, []byte("slot-2"))
	time.Sleep(30 * time.Millisecond)
	if cur := engines[1].CurrentVector(); cur[0] != 1 {
		t.Fatalf("expected fairness speed-limit to hold sender 0 at slot 1 while peers at 0, got %v", cur)
	}

	// Once senders 1 and 2 finish Slot 1, deltas become [1, 1, 1, 0] -> sorted [0, 1, 1, 1] -> delta_{(f+1)} = 1 > 0.5*1,
	// automatically unblocking sender 0's buffered Slot 2!
	if err := engines[1].BroadcastSlotAndWait(ctx, 1, []byte("s1-slot-1")); err != nil {
		t.Fatal(err)
	}
	if err := engines[2].BroadcastSlotAndWait(ctx, 1, []byte("s2-slot-1")); err != nil {
		t.Fatal(err)
	}
	got2, err := engines[1].WaitOrPullPayload(ctx, 0, 2)
	if err != nil || !bytes.Equal(got2, []byte("slot-2")) {
		t.Fatalf("expected sender 0 slot 2 to unblock after peers caught up, got (%q, %v)", got2, err)
	}
}
