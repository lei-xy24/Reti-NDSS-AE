package ecdsa

import (
	"testing"
)

func TestECDSAPersistenceAndDomainSeparation(t *testing.T) {
	tmp := t.TempDir()
	const n = 4
	if err := SaveDealerKeys(tmp, n); err != nil {
		t.Fatalf("SaveDealerKeys failed: %v", err)
	}
	stores := make([]*KeyStore, n)
	for i := 0; i < n; i++ {
		if !HasKeyFile(tmp, int64(i)) {
			t.Fatalf("expected HasKeyFile=true for replica %d", i)
		}
		ks, err := LoadKeyStore(tmp, int64(i))
		if err != nil {
			t.Fatalf("LoadKeyStore(%d) failed: %v", i, err)
		}
		stores[i] = ks
	}

	msg := FormatAPIDMsg("VANILLA", 1, 7, []byte("digest-a"))
	sig := stores[1].Sign(msg)
	if len(sig) == 0 {
		t.Fatalf("expected non-empty ECDSA signature")
	}
	for i := 0; i < n; i++ {
		if !stores[i].Verify(1, msg, sig) {
			t.Fatalf("replica %d failed to verify valid signature from replica 1", i)
		}
	}
	if stores[0].Verify(2, msg, sig) {
		t.Fatalf("wrong signer ID must not verify")
	}
	otherMsg := FormatAPIDMsg("VANILLA", 1, 7, []byte("digest-b"))
	if stores[0].Verify(1, otherMsg, sig) {
		t.Fatalf("different digest must not verify")
	}
	otherSlot := FormatAPIDMsg("VANILLA", 1, 8, []byte("digest-a"))
	if stores[0].Verify(1, otherSlot, sig) {
		t.Fatalf("different slot/instance must not verify")
	}
}

func TestConcatenatedECDSAQCVerification(t *testing.T) {
	const n = 7
	const quorum = 5
	stores := NewInMemoryKeyStores(n)

	msg := []byte("DUMBONG-QCBC-SLOT-42-PAYLOAD")
	shares := make(map[int64][]byte, quorum)
	for _, id := range []int64{0, 2, 3, 5, 6} {
		shares[id] = stores[id].Sign(msg)
	}

	qc, ok := stores[0].ConcatenateQC(n, quorum, shares)
	if !ok || qc == nil {
		t.Fatalf("ConcatenateQC failed on %d valid ECDSA shares", quorum)
	}
	for i := 0; i < n; i++ {
		if !stores[i].VerifyConcatenatedQC(n, msg, quorum, qc) {
			t.Fatalf("VerifyConcatenatedQC failed on replica %d", i)
		}
	}
	if stores[0].VerifyConcatenatedQC(n, []byte("TAMPERED-MSG"), quorum, qc) {
		t.Fatalf("VerifyConcatenatedQC must reject tampered message")
	}
	if stores[0].VerifyConcatenatedQC(n, msg, quorum+1, qc) {
		t.Fatalf("VerifyConcatenatedQC must reject threshold > signer count")
	}

	// Corrupt a single byte inside the concatenated signature stream -> must fail individual verification.
	badQC := qc.Clone()
	badQC.Sig[len(badQC.Sig)-3] ^= 0x01
	if stores[0].VerifyConcatenatedQC(n, msg, quorum, badQC) {
		t.Fatalf("VerifyConcatenatedQC must reject corrupted individual ECDSA signature")
	}
}
