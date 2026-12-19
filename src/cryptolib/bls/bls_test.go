package bls

import (
	"bytes"
	"fmt"
	"testing"
)

func TestBLSKeyPersistenceAndKOSKVerification(t *testing.T) {
	tmp := t.TempDir()
	const n = 7
	const coinThresh = 5 // 2f+1 for f=2

	if err := SaveDealerKeys(tmp, n, coinThresh); err != nil {
		t.Fatalf("SaveDealerKeys failed: %v", err)
	}

	stores := make([]*KeyStore, n)
	for i := 0; i < n; i++ {
		if !HasKeyFile(tmp, int64(i)) {
			t.Fatalf("missing key file for replica %d", i)
		}
		ks, err := LoadKeyStore(tmp, int64(i))
		if err != nil {
			t.Fatalf("LoadKeyStore(%d) failed: %v", i, err)
		}
		stores[i] = ks
	}

	msg := FormatQCBroadcastMsg(2, 11, []byte("digest-payload-1234567890123456"))
	shares := make(map[int64][]byte, 5)
	for i := 0; i < 5; i++ {
		sh := stores[i].Sign(msg)
		if !stores[6].VerifyShare(int64(i), msg, sh) {
			t.Fatalf("VerifyShare failed for honest signer %d", i)
		}
		shares[int64(i)] = sh
	}

	qc, evicted, ok := stores[0].TryAggregateQC(msg, 5, shares)
	if !ok || qc == nil || len(evicted) != 0 {
		t.Fatalf("TryAggregateQC failed on honest shares: ok=%v evicted=%v", ok, evicted)
	}
	for i := 0; i < n; i++ {
		if !stores[i].VerifyQC(msg, 5, qc) {
			t.Fatalf("VerifyQC failed on replica %d", i)
		}
		if stores[i].VerifyQC(msg, 6, qc) {
			t.Fatalf("VerifyQC must fail when threshold=6 > 5 signers")
		}
	}
}

func TestOptimisticBatchVerifyFallbackAndBlocklist(t *testing.T) {
	const n = 7
	const quorum = 5
	stores := NewInMemoryKeyStores(n, quorum)

	msg1 := FormatPBMsg("TEST-PB", 1, 1, 0, 1, []byte("hash-msg-1"))
	shares := make(map[int64][]byte)

	// Node 1 sends valid G1 point for a DIFFERENT message; Node 2 sends malformed garbage bytes.
	shares[0] = stores[0].Sign(msg1)
	shares[1] = stores[1].Sign([]byte("wrong-message"))
	shares[2] = bytes.Repeat([]byte{0xAB}, SigSize)
	shares[3] = stores[3].Sign(msg1)
	shares[4] = stores[4].Sign(msg1)
	shares[5] = stores[5].Sign(msg1)

	// Only 4 honest shares so far (0, 3, 4, 5) < quorum=5: should evict & blocklist 1 and 2, returning ok=false.
	qc, evicted, ok := stores[0].TryAggregateQC(msg1, quorum, shares)
	if ok || qc != nil {
		t.Fatalf("expected TryAggregateQC to wait for 5th honest share, got ok=%v", ok)
	}
	if !stores[0].IsBlocked(1) || !stores[0].IsBlocked(2) {
		t.Fatalf("expected signers 1 and 2 to be added to blocklist, blocked=%v", stores[0].BlockedSigners())
	}
	if len(evicted) != 2 {
		t.Fatalf("expected 2 evicted signers, got %v", evicted)
	}

	// Add 5th honest share (node 6); even with nodes 1 & 2 still sitting in `shares`,
	// blocklist excludes them on the optimistic fast-path!
	shares[6] = stores[6].Sign(msg1)
	qc, evicted2, ok := stores[0].TryAggregateQC(msg1, quorum, shares)
	if !ok || qc == nil || len(evicted2) != 0 {
		t.Fatalf("TryAggregateQC after blocklisting failed: ok=%v evicted=%v", ok, evicted2)
	}
	if !stores[3].VerifyQC(msg1, quorum, qc) {
		t.Fatalf("VerifyQC failed on recovered QC")
	}
}

func TestCrossQCMultiMessageCompression(t *testing.T) {
	const n = 10
	const quorum = 7 // n=10, f=3 => 2f+1 = 7
	stores := NewInMemoryKeyStores(n, quorum)

	qcs := make([]*QC, n)
	msgs := make([][]byte, n)

	for chain := 0; chain < n; chain++ {
		if chain == 4 {
			// Simulate chain 4 still at slot 0 (empty QC).
			continue
		}
		digest := []byte(fmt.Sprintf("chain-%d-slot-%d-digest", chain, chain+1))
		msg := FormatQCBroadcastMsg(int64(chain), chain+1, digest)
		msgs[chain] = msg

		sh := make(map[int64][]byte, quorum)
		for s := 0; s < quorum; s++ {
			signer := int64((chain + s) % n)
			sh[signer] = stores[signer].Sign(msg)
		}
		qc, _, ok := stores[0].TryAggregateQC(msg, quorum, sh)
		if !ok {
			t.Fatalf("failed to build QC for chain %d", chain)
		}
		qcs[chain] = qc
	}

	bitmaps, aggSig, err := AggregateMultiQC(qcs)
	if err != nil {
		t.Fatalf("AggregateMultiQC failed: %v", err)
	}
	if len(aggSig) != SigSize {
		t.Fatalf("expected single 48-byte compressed G1 signature, got %d bytes", len(aggSig))
	}

	if !stores[9].VerifyMultiQC(msgs, quorum, bitmaps, aggSig) {
		t.Fatalf("VerifyMultiQC failed on valid compressed QCs")
	}

	// Tamper with one slot's message -> multi-pairing check must reject.
	badMsgs := make([][]byte, n)
	copy(badMsgs, msgs)
	badMsgs[2] = FormatQCBroadcastMsg(2, 999, []byte("tampered"))
	if stores[9].VerifyMultiQC(badMsgs, quorum, bitmaps, aggSig) {
		t.Fatalf("VerifyMultiQC accepted tampered message digest")
	}
}

func TestUniqueThresholdCoinWithBadShareFallback(t *testing.T) {
	const n = 7
	const thresh = 5
	stores := NewInMemoryKeyStores(n, thresh)

	coinInput := FormatSMVBACoinMsg(3, 1)

	// Subset A: {0, 1, 2, 3, 4}
	subA := make(map[int64][]byte)
	for _, id := range []int64{0, 1, 2, 3, 4} {
		subA[id] = stores[id].CoinSignShare(coinInput)
	}
	hashA, leaderA, _, okA := stores[0].TryCombineCoin(coinInput, subA)
	if !okA {
		t.Fatalf("TryCombineCoin failed on subset A")
	}

	// Subset B: {1 (poisoned!), 2, 3, 4, 5, 6} -> 5 honest + 1 poisoned
	subB := make(map[int64][]byte)
	subB[1] = stores[1].CoinSignShare([]byte("poisoned-coin-input"))
	for _, id := range []int64{2, 3, 4, 5, 6} {
		subB[id] = stores[id].CoinSignShare(coinInput)
	}
	hashB, leaderB, evicted, okB := stores[6].TryCombineCoin(coinInput, subB)
	if !okB {
		t.Fatalf("TryCombineCoin failed on subset B with 1 poisoned share")
	}
	if len(evicted) != 1 || evicted[0] != 1 {
		t.Fatalf("expected poisoned signer 1 to be evicted, got %v", evicted)
	}
	if !bytes.Equal(hashA, hashB) || leaderA != leaderB {
		t.Fatalf("threshold coin uniqueness violated: (%x, %d) vs (%x, %d)", hashA, leaderA, hashB, leaderB)
	}
}

func TestBoldyrevaLowAndHighThresholdBLSQC(t *testing.T) {
	tmp := t.TempDir()
	const n = 7
	const lowThresh = 3  // f+1 for f=2 (Dumbo PRBC)
	const highThresh = 5 // 2f+1 for f=2 (Dumbo CKPS01 CBC)

	if err := SaveDealerKeys(tmp, n, highThresh); err != nil {
		t.Fatalf("SaveDealerKeys failed: %v", err)
	}
	stores := make([]*KeyStore, n)
	for i := 0; i < n; i++ {
		ks, err := LoadKeyStore(tmp, int64(i))
		if err != nil {
			t.Fatalf("LoadKeyStore(%d) failed: %v", i, err)
		}
		stores[i] = ks
	}

	for _, thresh := range []int{lowThresh, highThresh} {
		msg := FormatPRBCDoneMsg(9, 2, []byte(fmt.Sprintf("thresh-%d", thresh)))
		subA := make(map[int64][]byte, thresh)
		subB := make(map[int64][]byte, thresh)
		for i := 0; i < thresh; i++ {
			idA := int64(i)
			shA := stores[idA].ThreshSignShare(thresh, msg)
			if !stores[6].ThreshVerifyShare(thresh, idA, msg, shA) {
				t.Fatalf("ThreshVerifyShare(t=%d) failed for honest signer %d", thresh, idA)
			}
			if stores[6].ThreshVerifyShare(thresh, idA, []byte("wrong"), shA) {
				t.Fatalf("ThreshVerifyShare(t=%d) accepted wrong message", thresh)
			}
			subA[idA] = shA

			idB := int64(n - 1 - i)
			subB[idB] = stores[idB].ThreshSignShare(thresh, msg)
		}

		qcA, okA := stores[0].ThreshCombine(thresh, msg, subA)
		qcB, okB := stores[1].ThreshCombine(thresh, msg, subB)
		if !okA || !okB {
			t.Fatalf("ThreshCombine(t=%d) failed: okA=%v okB=%v", thresh, okA, okB)
		}
		// Shamir polynomial uniqueness: two disjoint/different subsets must yield the exact same threshold signature!
		if !bytes.Equal(qcA.Sig, qcB.Sig) {
			t.Fatalf("ThreshCombine(t=%d) signature not unique across subsets", thresh)
		}
		if !stores[4].ThreshVerifyQC(thresh, msg, qcA) || !stores[5].ThreshVerifyQC(thresh, msg, qcB) {
			t.Fatalf("ThreshVerifyQC(t=%d) failed on valid threshold signature", thresh)
		}
		if stores[4].ThreshVerifyQC(thresh, []byte("tampered"), qcA) {
			t.Fatalf("ThreshVerifyQC(t=%d) accepted tampered message", thresh)
		}
	}
}
