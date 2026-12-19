package ra

import (
	"bytes"
	"context"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"testing"
	"time"
)

type raTestHandler struct {
	ct *CTEngine
}

func (h *raTestHandler) HandleClientRequest(bool, []byte) {}
func (h *raTestHandler) HandleRBCMsg([]byte)              {}
func (h *raTestHandler) HandleECRBCMsg(raw []byte) {
	if h.ct != nil {
		h.ct.HandleMsg(raw)
	}
}
func (h *raTestHandler) HandleABAMsg([]byte)  {}
func (h *raTestHandler) HandlePRFMsg([]byte)  {}
func (h *raTestHandler) HandleMVBAMsg([]byte) {}

func TestCTRASingleAndMultiSlotBundleAndNonCodewordRejection(t *testing.T) {
	const n = 4
	const f = 1
	cryptoSuite := cryptolib.NewInMemoryCryptoSuite(n, f+1)
	net := communication.NewInMemoryNetwork(n)

	engines := make([]*CTEngine, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), cryptoSuite[i])
		engines[i] = NewCTEngine(int64(i), n, message.ECRBC, cryptoSuite[i], tr, logging.NewDiscardLogger())
		net.Register(int64(i), cryptoSuite[i], &raTestHandler{ct: engines[i]})
	}

	// 1. Multi-slot bundle agreement (3 blocks in one CT-RA instance, with replica 2 proposing late after peers already echoed).
	blocks := [][]byte{
		[]byte("reti-slot-1-payload-alpha"),
		[]byte("reti-slot-2-payload-beta-longer-body"),
		[]byte("reti-slot-3-payload-gamma"),
	}
	perNodeProposals := make([][]message.RASlotFragment, n)
	for i := 0; i < n; i++ {
		perNodeProposals[i] = make([]message.RASlotFragment, len(blocks))
	}
	for sIdx, blk := range blocks {
		shards, ok := ecrbc.ErasureEncoding(blk, f+1, n)
		if !ok {
			t.Fatalf("ErasureEncoding failed for slot %d", sIdx)
		}
		root, proofs := cryptolib.BuildMerkleTree(shards)
		for i := 0; i < n; i++ {
			perNodeProposals[i][sIdx] = message.RASlotFragment{
				Root:     root,
				Branch:   proofs[i],
				Fragment: shards[i],
			}
		}
	}

	engines[0].ProposeSlots(10, perNodeProposals[0])
	engines[1].ProposeSlots(10, perNodeProposals[1])
	// Byzantine node 3 proposes a bogus non-codeword Merkle tree.
	badShards := [][]byte{[]byte("aaaa11112222"), []byte("bbbb33334444"), []byte("cccc55556666"), []byte("dddd77778888")}
	badRoot, badProofs := cryptolib.BuildMerkleTree(badShards)
	engines[3].ProposeSingle(10, badRoot, badProofs[3], badShards[3])
	// Honest node 2 proposes slightly later.
	time.Sleep(15 * time.Millisecond)
	engines[2].ProposeSlots(10, perNodeProposals[2])

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for i := 0; i < 3; i++ {
		got, err := engines[i].WaitDecide(ctx, 10)
		if err != nil {
			t.Fatalf("honest replica %d WaitDecide failed: %v", i, err)
		}
		if len(got) != len(blocks) {
			t.Fatalf("replica %d decided %d slots, want %d", i, len(got), len(blocks))
		}
		for sIdx := range blocks {
			if !bytes.Equal(got[sIdx], blocks[sIdx]) {
				t.Fatalf("replica %d slot %d mismatch: got %q, want %q", i, sIdx, got[sIdx], blocks[sIdx])
			}
		}
	}

	// 2. Non-codeword Merkle root proposed by ALL replicas must NEVER send READY or decide (Figure 5 lines 78-80).
	for i := 0; i < n; i++ {
		engines[i].ProposeSingle(20, badRoot, badProofs[i], badShards[i])
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer shortCancel()
	if vals, err := engines[0].WaitDecide(shortCtx, 20); err == nil {
		t.Fatalf("expected non-codeword root to be rejected by CT-RA, but decided %v", vals)
	}
}
