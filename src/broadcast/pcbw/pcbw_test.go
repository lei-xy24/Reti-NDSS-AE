package pcbw

import (
	"bytes"
	"crypto/sha256"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"testing"
)

func mustSerializeProposal(t *testing.T, sender int64, epoch int, prevHash []byte, batch []byte) ([]byte, []byte) {
	t.Helper()
	p := message.SQBlockProposal{
		Sender:   sender,
		Epoch:    epoch,
		PrevHash: append([]byte(nil), prevHash...),
		Batch:    append([]byte(nil), batch...),
	}
	raw, err := p.Serialize()
	if err != nil {
		t.Fatalf("Serialize SQBlockProposal failed: %v", err)
	}
	sum := sha256.Sum256(raw)
	return raw, sum[:]
}

func TestPCBWChainContinuityAndNonOverwritingStore(t *testing.T) {
	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	eng := NewEngine(1, n, message.ECRBC, suite[1], nil, logging.NewDiscardLogger())

	// Canonical chain: epoch 1 -> epoch 2.
	b1, h1 := mustSerializeProposal(t, 0, 1, nil, []byte("canonical-ep1"))
	b2, h2 := mustSerializeProposal(t, 0, 2, h1, []byte("canonical-ep2"))
	eng.StoreVerifiedChain(0, 1, [][]byte{b1, b2})

	// Alternate conflicting suffix: epoch 2..3 linking back to a different epoch-1 hash.
	_, fakeH1 := mustSerializeProposal(t, 0, 1, nil, []byte("equivocated-ep1"))
	alt2, hAlt2 := mustSerializeProposal(t, 0, 2, fakeH1, []byte("equivocated-ep2"))
	alt3, hAlt3 := mustSerializeProposal(t, 0, 3, hAlt2, []byte("equivocated-ep3"))
	eng.StoreVerifiedChain(0, 2, [][]byte{alt2, alt3})

	// 1. Canonical range [1..2] anchored at h2 must still succeed and return [b1, b2].
	chain12, ok := eng.GetChainProposals(0, 1, 2, h2)
	if !ok || len(chain12) != 2 {
		t.Fatalf("canonical chain [1..2] lost after conflicting StoreVerifiedChain: ok=%v len=%d", ok, len(chain12))
	}
	if !bytes.Equal(chain12[0], b1) || !bytes.Equal(chain12[1], b2) {
		t.Fatalf("canonical chain [1..2] bytes corrupted")
	}

	// 2. Querying [1..3] anchored at hAlt3 must fail because alt2.PrevHash == fakeH1 != h1.
	if badChain, ok := eng.GetChainProposals(0, 1, 3, hAlt3); ok {
		t.Fatalf("expected broken interior hash link [1..3] to be rejected, got %d proposals", len(badChain))
	}

	// 3. Querying [2..3] anchored at hAlt3 remains content-addressable via rawByHash.
	chain23, ok := eng.GetChainProposals(0, 2, 3, hAlt3)
	if !ok || len(chain23) != 2 || !bytes.Equal(chain23[0], alt2) || !bytes.Equal(chain23[1], alt3) {
		t.Fatalf("content-addressed [2..3] lookup failed: ok=%v", ok)
	}
}
