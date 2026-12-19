package qcbroadcast

import (
	"bytes"
	"context"
	"crypto/sha256"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/quorum"
	"testing"
	"time"
)

type qcTestHandler struct {
	eng *Engine
}

func (h *qcTestHandler) HandleClientRequest(_ bool, _ []byte) {}
func (h *qcTestHandler) HandleRBCMsg(_ []byte)                {}
func (h *qcTestHandler) HandleABAMsg(_ []byte)                {}
func (h *qcTestHandler) HandlePRFMsg(_ []byte)                {}
func (h *qcTestHandler) HandleECRBCMsg(raw []byte)            { h.eng.HandleMsg(raw) }
func (h *qcTestHandler) HandleMVBAMsg(_ []byte)               {}

func TestQCBroadcastRejectsUncertifiedIntermediateCacheAndResetsWatermark(t *testing.T) {
	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	eng := NewEngine(1, n, suite[1], nil, logging.NewDiscardLogger(), false, 0)

	prov1 := []byte("provisional-slot-1")
	sum1 := sha256.Sum256(prov1)
	prov2 := []byte("provisional-slot-2")
	sum2 := sha256.Sum256(prov2)

	// Simulate two provisional proposals stored before any QC commit digest arrives for slot 1.
	eng.mu.Lock()
	sl1 := eng.getOrCreateLocked(slotKey{sender: 0, slot: 1})
	sl1.payload = append([]byte(nil), prov1...)
	sl1.payloadDigest = sum1[:]

	sl2 := eng.getOrCreateLocked(slotKey{sender: 0, slot: 2})
	sl2.payload = append([]byte(nil), prov2...)
	sl2.payloadDigest = sum2[:]
	eng.advanceContiguousPayloadLocked(0)

	// Even if latestCert/orderedCert advances to slot 2, slot 1 has no committedDigest yet.
	eng.latestCert[0] = SlotCert{Slot: 2, Digest: append([]byte(nil), sum2[:]...)}
	eng.orderedCert[0] = SlotCert{Slot: 2, Digest: append([]byte(nil), sum2[:]...)}
	if eng.contiguousPayload[0] != 2 {
		eng.mu.Unlock()
		t.Fatalf("precondition contiguousPayload[0]=%d, want 2", eng.contiguousPayload[0])
	}
	eng.mu.Unlock()

	// WaitOrPullPayload for slot 1 with expectedDigest=nil must NOT return uncertified prov1.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if got, err := eng.WaitOrPullPayload(ctx, 0, 1); err == nil {
		t.Fatalf("expected WaitOrPullPayload on uncertified intermediate slot to block/fail, got %q", got)
	}

	eng.mu.Lock()
	if sl1.fixed {
		eng.mu.Unlock()
		t.Fatalf("uncertified intermediate slot 1 must not be marked fixed")
	}
	eng.mu.Unlock()

	// When a committed certificate for slot 1 arrives with a conflicting digest,
	// slot 1's provisional payload must be invalidated AND contiguousPayload[0] reset to 0.
	otherSum := sha256.Sum256([]byte("committed-other-slot-1"))
	eng.RegisterCommittedCert(0, SlotCert{Slot: 1, Digest: otherSum[:]})

	eng.mu.Lock()
	defer eng.mu.Unlock()
	if sl1.payload != nil || sl1.payloadClosed {
		t.Fatalf("conflicting provisional payload on slot 1 was not invalidated")
	}
	if eng.contiguousPayload[0] != 0 {
		t.Fatalf("contiguousPayload[0]=%d after slot-1 invalidation, want 0", eng.contiguousPayload[0])
	}
}

func TestQCBroadcastSenderAssembledQCSelfServesCommittedDigest(t *testing.T) {
	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	engines := make([]*Engine, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		engines[i] = NewEngine(int64(i), n, suite[i], tr, logging.NewDiscardLogger(), false, 0)
		net.Register(int64(i), suite[i], &qcTestHandler{eng: engines[i]})
	}

	payload := []byte("sender0-slot1-batch")
	sum := sha256.Sum256(payload)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := engines[0].BroadcastSlotAndWait(ctx, 1, payload); err != nil {
		t.Fatalf("BroadcastSlotAndWait(1) failed: %v", err)
	}

	engines[0].mu.Lock()
	sl := engines[0].slots[slotKey{sender: 0, slot: 1}]
	fixed := sl != nil && sl.fixed
	committed := append([]byte(nil), sl.committedDigest...)
	latestBeforeNext := engines[0].latestCert[0].Slot
	engines[0].mu.Unlock()

	if !fixed || !bytes.Equal(committed, sum[:]) {
		t.Fatalf("sender slot 1 not certified upon assembling QC: fixed=%v committed=%x", fixed, committed)
	}
	if latestBeforeNext != 0 {
		t.Fatalf("sender latestCert[0].Slot=%d bumped prematurely before PrevQC piggyback", latestBeforeNext)
	}

	// Peer 3 never received slot 1's proposal; drop proposals to peer 3 on the network or pull directly via WaitOrPullPayload.
	engines[3].mu.Lock()
	if sl3, ok := engines[3].slots[slotKey{sender: 0, slot: 1}]; ok {
		engines[3].invalidateSlotPayloadLocked(0, 1, sl3)
	}
	engines[3].mu.Unlock()
	engines[3].RegisterCommittedCert(0, SlotCert{Slot: 1, Digest: sum[:]})

	got, err := engines[3].WaitOrPullPayload(ctx, 0, 1)
	if err != nil {
		t.Fatalf("peer 3 WaitOrPullPayload failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("recovered payload mismatch: got %q want %q", got, payload)
	}
}
