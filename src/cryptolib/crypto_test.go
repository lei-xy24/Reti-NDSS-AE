package cryptolib

import (
	"bytes"
	prf "bftlib/src/cryptolib/threshprf"
	"testing"
)

func TestPairwiseMACAuthentication(t *testing.T) {
	tmpDir := t.TempDir()
	if err := SaveMACKeyDealer(tmpDir, 4); err != nil {
		t.Fatalf("SaveMACKeyDealer failed: %v", err)
	}
	if err := prf.SaveDealerKeys(tmpDir, 4, 2); err != nil {
		t.Fatalf("SaveDealerKeys failed: %v", err)
	}

	nodes := make([]*Crypto, 4)
	for i := 0; i < 4; i++ {
		c, err := LoadReplicaCrypto(tmpDir, int64(i), 2)
		if err != nil {
			t.Fatalf("LoadReplicaCrypto(%d) failed: %v", i, err)
		}
		nodes[i] = c
	}

	msg := []byte("consensus-payload")
	mac0to1, err := nodes[0].GenMAC(1, msg)
	if err != nil || len(mac0to1) == 0 {
		t.Fatalf("GenMAC failed: %v", err)
	}

	if !nodes[1].VerifyMAC(0, msg, mac0to1) {
		t.Fatalf("node 1 failed to verify valid MAC from node 0")
	}
	if nodes[0].VerifyMAC(0, msg, mac0to1) {
		t.Fatalf("reflection attack succeeded: (0->1) MAC accepted by node 0")
	}
	if nodes[2].VerifyMAC(0, msg, mac0to1) {
		t.Fatalf("cross-node forwarding succeeded: (0->1) MAC accepted by node 2")
	}

	forgedBy2, err := nodes[2].GenMAC(1, msg)
	if err != nil {
		t.Fatalf("GenMAC by node 2 failed: %v", err)
	}
	if nodes[1].VerifyMAC(0, msg, forgedBy2) {
		t.Fatalf("impersonation attack succeeded: node 2 forged a message as node 0 to node 1")
	}
}

func TestIndexBoundMerkleTree(t *testing.T) {
	for _, n := range []int{4, 5, 7, 10} {
		shards := make([][]byte, n)
		for i := 0; i < n; i++ {
			shards[i] = []byte("identical-shard-content")
		}
		root, proofs := BuildMerkleTree(shards)
		if len(root) != 32 || len(proofs) != n {
			t.Fatalf("invalid tree for n=%d", n)
		}
		for i := 0; i < n; i++ {
			if !VerifyMerkleProof(root, i, n, shards[i], proofs[i]) {
				t.Fatalf("valid proof failed for n=%d idx=%d", n, i)
			}
			other := (i + 1) % n
			if VerifyMerkleProof(root, other, n, shards[i], proofs[i]) {
				t.Fatalf("proof for idx=%d falsely verified at idx=%d for n=%d", i, other, n)
			}
			if VerifyMerkleProof(root, i, n, []byte("tampered"), proofs[i]) {
				t.Fatalf("tampered shard falsely verified")
			}
		}
	}
}

func TestCoinInputDomainSeparation(t *testing.T) {
	c1 := GenCoinInput(8, 1)
	c2 := GenCoinInput(9, 0)
	if bytes.Equal(c1, c2) {
		t.Fatalf("GenCoinInput collided for (8,1) and (9,0)")
	}
	ce := GenCoinInput(2, -1)
	ca := GenCoinInput(2, 0)
	if bytes.Equal(ce, ca) {
		t.Fatalf("Election coin input collided with RABA coin input")
	}
}
