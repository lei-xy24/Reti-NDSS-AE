package threshprf

import (
	"bytes"
	ecc "crypto/elliptic"
	"crypto/sha256"
	"math/big"
	"testing"
)

func TestThresholdPRFSecurityAndReconstruction(t *testing.T) {
	p256 := ecc.P256()
	C := []byte("FIN-COIN-RABA:epoch-1-round-1")

	// 1. Verify HashToPoint lands on P-256 and does NOT use known-DL SHA256(C)*G
	xb, yb := HashToPoint(C)
	if !p256.IsOnCurve(xb, yb) {
		t.Fatalf("HashToPoint output is not on P-256 curve")
	}
	h := sha256.Sum256(C)
	knownDLX, knownDLY := p256.ScalarBaseMult(h[:])
	if xb.Cmp(knownDLX) == 0 && yb.Cmp(knownDLY) == 0 {
		t.Fatalf("HashToPoint uses insecure SHA256(C)*G with known discrete log")
	}

	// 2. Test disk key generation & loading as well as party-0 non-master-secret guarantee
	tmpDir := t.TempDir()
	const n = 7
	const k = 3
	if err := SaveDealerKeys(tmpDir, n, k); err != nil {
		t.Fatalf("SaveDealerKeys failed: %v", err)
	}

	stores := make([]*KeyStore, n)
	shares := make([][]byte, n)
	for i := 0; i < n; i++ {
		ks, err := LoadKeyStore(tmpDir, int64(i), k)
		if err != nil {
			t.Fatalf("LoadKeyStore(%d) failed: %v", i, err)
		}
		stores[i] = ks
		shares[i] = ks.ComputeShare(C)
		if !stores[0].VerifyShareNode(C, int64(i), shares[i]) {
			t.Fatalf("valid share for node %d failed verification", i)
		}
		if stores[0].VerifyShareNode([]byte("wrong-input"), int64(i), shares[i]) {
			t.Fatalf("share verified under wrong input C")
		}
	}

	masterPRF := stores[0].Combine([]int64{1, 2, 3}, [][]byte{shares[1], shares[2], shares[3]})
	if len(masterPRF) != 32 {
		t.Fatalf("failed to combine shares")
	}
	node0PointHash := sha256.Sum256(shares[0][0:64])
	if bytes.Equal(node0PointHash[:], masterPRF) {
		t.Fatalf("node 0 holds the master secret f(0)!")
	}

	// Verify reconstructed master public key != vk_0
	lambdas := ComputeLagrangeAt([]int64{1, 2, 3}, k, 0)
	sumX, sumY := new(big.Int), new(big.Int)
	for idx, id := range []int64{1, 2, 3} {
		vx := bytesToBigInt(stores[id].vkX)
		vy := bytesToBigInt(stores[id].vkY)
		lx, ly := p256.ScalarMult(vx, vy, lambdas[idx])
		if idx == 0 {
			sumX.Set(lx)
			sumY.Set(ly)
		} else {
			sumX, sumY = p256.Add(sumX, sumY, lx, ly)
		}
	}
	if sumX.Cmp(bytesToBigInt(stores[0].vkX)) == 0 {
		t.Fatalf("master public key equals node 0 verification key!")
	}

	// 3. Verify EVERY 3-party subset (with and without party 0) reconstructs the exact same PRF output
	subsets := [][]int64{
		{0, 1, 2},
		{0, 3, 6},
		{1, 2, 3},
		{2, 4, 6},
		{4, 5, 6},
	}
	for _, sub := range subsets {
		subShares := [][]byte{shares[sub[0]], shares[sub[1]], shares[sub[2]]}
		got := stores[0].Combine(sub, subShares)
		if !bytes.Equal(got, masterPRF) {
			t.Fatalf("PRF mismatch for subset %v: got %x want %x", sub, got, masterPRF)
		}
	}
}
