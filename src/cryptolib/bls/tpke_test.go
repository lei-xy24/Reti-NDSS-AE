package bls

import (
	"bytes"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

func TestBaekZhengTPKEEncryptVerifyAndThresholdDecrypt(t *testing.T) {
	const n = 7 // f = 2, TPKE threshold = f + 1 = 3, coinThreshold = 5
	stores := NewInMemoryKeyStores(n, 5)

	plain := []byte("dumbo-tpke-atomic-broadcast-batch-payload")
	ct, err := stores[0].TPKEEncrypt(plain)
	if err != nil {
		t.Fatalf("TPKEEncrypt failed: %v", err)
	}

	// Tampered ciphertext must fail public CCA2 validity check on all replicas.
	tampered := make([]byte, len(ct))
	copy(tampered, ct)
	tampered[len(tampered)-1] ^= 0x55
	if _, ok := TPKEParseAndVerifyCiphertext(tampered); ok {
		t.Fatalf("expected tampered ciphertext to fail CCA2 validity check")
	}
	if _, _, ok := stores[1].TPKEDecShare(tampered); ok {
		t.Fatalf("expected TPKEDecShare to refuse producing share on tampered ciphertext")
	}

	// Collect f + 1 = 3 decryption shares from non-contiguous honest subset {1, 4, 6}.
	subset := []int64{1, 4, 6}
	verified := make(map[int64]bls12381.G2Affine)
	var parsedRef *ParsedTPKECiphertext
	for _, id := range subset {
		sh, parsed, ok := stores[id].TPKEDecShare(ct)
		if !ok {
			t.Fatalf("replica %d TPKEDecShare failed", id)
		}
		if parsedRef == nil {
			parsedRef = parsed
		}
		// Wrong signer attribution must be rejected by TPKEVerifyShareParsed.
		wrongID := (id + 1) % int64(n)
		if _, badOK := stores[2].TPKEVerifyShareParsed(wrongID, parsedRef, sh); badOK {
			t.Fatalf("expected decryption share from %d attributed to %d to fail pairing verification", id, wrongID)
		}
		pt, ok := stores[2].TPKEVerifyShareParsed(id, parsedRef, sh)
		if !ok {
			t.Fatalf("valid decryption share from %d failed pairing verification", id)
		}
		verified[id] = pt
	}

	// Fewer than f + 1 shares must not decrypt.
	twoShares := map[int64]bls12381.G2Affine{
		1: verified[1],
		4: verified[4],
	}
	if _, ok := stores[2].TPKECombineAndDecryptParsed(parsedRef, twoShares); ok {
		t.Fatalf("expected < f+1 shares to be rejected")
	}

	dec, ok := stores[2].TPKECombineAndDecryptParsed(parsedRef, verified)
	if !ok {
		t.Fatalf("TPKECombineAndDecryptParsed failed with f+1=3 valid shares")
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("decrypted plaintext mismatch: got %q, want %q", dec, plain)
	}

	// Empty plaintext carrier encryption & threshold decryption must also round-trip cleanly.
	emptyCT, err := stores[3].TPKEEncrypt(nil)
	if err != nil {
		t.Fatalf("TPKEEncrypt(nil) failed: %v", err)
	}
	emptyShares := make(map[int64]bls12381.G2Affine)
	var emptyParsed *ParsedTPKECiphertext
	for _, id := range []int64{0, 2, 5} {
		sh, parsed, ok := stores[id].TPKEDecShare(emptyCT)
		if !ok {
			t.Fatalf("TPKEDecShare(emptyCT) failed on %d", id)
		}
		emptyParsed = parsed
		pt, ok := stores[0].TPKEVerifyShareParsed(id, emptyParsed, sh)
		if !ok {
			t.Fatalf("TPKEVerifyShareParsed(emptyCT) failed on %d", id)
		}
		emptyShares[id] = pt
	}
	emptyDec, ok := stores[0].TPKECombineAndDecryptParsed(emptyParsed, emptyShares)
	if !ok || len(emptyDec) != 0 {
		t.Fatalf("expected empty carrier plaintext, got ok=%v len=%d", ok, len(emptyDec))
	}
}
