package bls

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"fmt"
	"math/big"
	"sort"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

const (
	// TPKEShareSize is the compressed byte length of a Baek-Zheng G2 decryption share U_i = x_i * U.
	TPKEShareSize = PubKeySize // 96 bytes

	// tpkeHeaderLen = 4B magic ('T','P','K',1) + 96B compressed U (G2) + 48B compressed W (G1).
	tpkeHeaderLen = 4 + PubKeySize + SigSize
	tpkeGCMTagLen = 16
)

var (
	dstTPKECCA2   = []byte("BAEKZHENG-BLS12381-TPKE-CCA2-V1")
	tpkeDEMDomain = []byte("BAEKZHENG-BLS12381-TPKE-DEM-KEY-V1:")
)

// ParsedTPKECiphertext caches the verified curve points and DEM payload of a valid Baek-Zheng ciphertext
// so verifying O(n) incoming decryption shares does not re-parse or re-verify the ciphertext itself.
type ParsedTPKECiphertext struct {
	U      bls12381.G2Affine
	UBytes [PubKeySize]byte
	H      bls12381.G1Affine
	W      bls12381.G1Affine
	V      []byte
}

func (ks *KeyStore) selectTPKESuite() (int, *big.Int, *bls12381.G2Affine, []bls12381.G2Affine, bool) {
	if ks == nil {
		return 0, nil, nil, nil, false
	}
	if ks.tpkeThreshold > 0 && ks.tpkeSKBig != nil && len(ks.tpkePKs) == ks.n {
		return ks.tpkeThreshold, ks.tpkeSKBig, &ks.tpkeMPK, ks.tpkePKs, true
	}
	if ks.lowThreshold > 0 && ks.lowSKBig != nil && len(ks.lowPKs) == ks.n {
		return ks.lowThreshold, ks.lowSKBig, &ks.lowMPK, ks.lowPKs, true
	}
	return 0, nil, nil, nil, false
}

// TPKEThreshold returns t = f + 1 for the (f+1, n) threshold encryption scheme.
func (ks *KeyStore) TPKEThreshold() int {
	t, _, _, _, ok := ks.selectTPKESuite()
	if !ok {
		return 0
	}
	return t
}

func deriveTPKEDEMKey(uBytes []byte, kPoint *bls12381.G2Affine) [sha256.Size]byte {
	kRaw := kPoint.Bytes()
	h := sha256.New()
	h.Write(tpkeDEMDomain)
	h.Write(uBytes)
	h.Write(kRaw[:])
	var key [sha256.Size]byte
	copy(key[:], h.Sum(nil))
	return key
}

func hashTPKECCA2(uBytes []byte, vBytes []byte) (bls12381.G1Affine, error) {
	buf := make([]byte, len(uBytes)+len(vBytes))
	copy(buf, uBytes)
	copy(buf[len(uBytes):], vBytes)
	return bls12381.HashToG1(buf, dstTPKECCA2)
}

// TPKEEncrypt implements Baek & Zheng (GLOBECOM '03, Section III-B) IND-CCA2 hybrid threshold encryption
// as specified in Dumbo (CCS '20 §7 & §8.1) and Speeding Dumbo (NDSS '22 §VI & Appendix A):
//   1. Sample r <-$ Fr*, compute U = r * G2 and ephemeral Diffie-Hellman point K = r * Y_MPK.
//   2. Encrypt plaintext V = AES-256-GCM_{H_2(U, K)}(plaintext).
//   3. Compute H = H_1(U || V) in G1 and public CCA2 validity tag W = r * H in G1.
//   4. Output C = ('T','P','K',1 || U || W || V).
func (ks *KeyStore) TPKEEncrypt(plaintext []byte) ([]byte, error) {
	_, _, mpk, _, ok := ks.selectTPKESuite()
	if !ok {
		return nil, fmt.Errorf("TPKE keystore suite not initialized")
	}

	_, rBig, err := randomNonZeroScalar()
	if err != nil {
		return nil, fmt.Errorf("TPKE sample scalar failed: %w", err)
	}

	var uPt, kPt bls12381.G2Affine
	uPt.ScalarMultiplicationBase(rBig)
	kPt.ScalarMultiplication(mpk, rBig)
	uRaw := uPt.Bytes()

	demKey := deriveTPKEDEMKey(uRaw[:], &kPt)
	blk, err := aes.NewCipher(demKey[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	var zeroNonce [12]byte
	vBytes := aead.Seal(nil, zeroNonce[:], plaintext, uRaw[:])

	hPt, err := hashTPKECCA2(uRaw[:], vBytes)
	if err != nil || hPt.IsInfinity() {
		return nil, fmt.Errorf("TPKE CCA2 hash-to-G1 failed: %v", err)
	}
	var wPt bls12381.G1Affine
	wPt.ScalarMultiplication(&hPt, rBig)
	wRaw := wPt.Bytes()

	out := make([]byte, tpkeHeaderLen+len(vBytes))
	out[0], out[1], out[2], out[3] = 'T', 'P', 'K', 1
	copy(out[4:4+PubKeySize], uRaw[:])
	copy(out[4+PubKeySize:tpkeHeaderLen], wRaw[:])
	copy(out[tpkeHeaderLen:], vBytes)
	return out, nil
}

// TPKEParseAndVerifyCiphertext publicly verifies Baek-Zheng CCA2 ciphertext validity:
// e(H_1(U || V), U) == e(W, G2).
// Any malformed or chosen-ciphertext payload is deterministically rejected by all honest replicas.
func TPKEParseAndVerifyCiphertext(ciphertext []byte) (*ParsedTPKECiphertext, bool) {
	if len(ciphertext) < tpkeHeaderLen+tpkeGCMTagLen {
		return nil, false
	}
	if ciphertext[0] != 'T' || ciphertext[1] != 'P' || ciphertext[2] != 'K' || ciphertext[3] != 1 {
		return nil, false
	}
	uSlice := ciphertext[4 : 4+PubKeySize]
	wSlice := ciphertext[4+PubKeySize : tpkeHeaderLen]
	vSlice := ciphertext[tpkeHeaderLen:]

	var parsed ParsedTPKECiphertext
	if _, err := parsed.U.SetBytes(uSlice); err != nil || parsed.U.IsInfinity() {
		return nil, false
	}
	if _, err := parsed.W.SetBytes(wSlice); err != nil || parsed.W.IsInfinity() {
		return nil, false
	}
	hPt, err := hashTPKECCA2(uSlice, vSlice)
	if err != nil || hPt.IsInfinity() {
		return nil, false
	}
	parsed.H = hPt

	var negW bls12381.G1Affine
	negW.Neg(&parsed.W)
	ok, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{parsed.H, negW},
		[]bls12381.G2Affine{parsed.U, g2Gen},
	)
	if err != nil || !ok {
		return nil, false
	}

	copy(parsed.UBytes[:], uSlice)
	parsed.V = make([]byte, len(vSlice))
	copy(parsed.V, vSlice)
	return &parsed, true
}

// TPKEDecShareFromParsed computes replica i's 96-byte decryption share U_i = x_i * U on an already-verified ciphertext.
func (ks *KeyStore) TPKEDecShareFromParsed(parsed *ParsedTPKECiphertext) ([]byte, bool) {
	_, sk, _, _, ok := ks.selectTPKESuite()
	if !ok || parsed == nil {
		return nil, false
	}
	var ui bls12381.G2Affine
	ui.ScalarMultiplication(&parsed.U, sk)
	if ui.IsInfinity() {
		return nil, false
	}
	raw := ui.Bytes()
	out := make([]byte, TPKEShareSize)
	copy(out, raw[:])
	return out, true
}

// TPKEDecShare verifies ciphertext validity and computes TPKE.DecShare(SK_i, ciphertext).
func (ks *KeyStore) TPKEDecShare(ciphertext []byte) ([]byte, *ParsedTPKECiphertext, bool) {
	parsed, ok := TPKEParseAndVerifyCiphertext(ciphertext)
	if !ok {
		return nil, nil, false
	}
	sh, ok := ks.TPKEDecShareFromParsed(parsed)
	if !ok {
		return nil, nil, false
	}
	return sh, parsed, true
}

// TPKEVerifyShareParsed verifies an incoming decryption share U_{j, signerID} against Y_{signerID}
// via Baek-Zheng's pairing check: e(H, U_{j, signerID}) == e(W, Y_{signerID}).
func (ks *KeyStore) TPKEVerifyShareParsed(signerID int64, parsed *ParsedTPKECiphertext, shareBytes []byte) (bls12381.G2Affine, bool) {
	var zero bls12381.G2Affine
	_, _, _, pks, ok := ks.selectTPKESuite()
	if !ok || parsed == nil || signerID < 0 || int(signerID) >= ks.n || len(shareBytes) != TPKEShareSize {
		return zero, false
	}
	var ui bls12381.G2Affine
	if _, err := ui.SetBytes(shareBytes); err != nil || ui.IsInfinity() {
		return zero, false
	}
	var negW bls12381.G1Affine
	negW.Neg(&parsed.W)
	valid, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{parsed.H, negW},
		[]bls12381.G2Affine{ui, pks[int(signerID)]},
	)
	if err != nil || !valid {
		return zero, false
	}
	return ui, true
}

// TPKECombineAndDecryptParsed interpolates t = f + 1 verified decryption shares in G2
// (K = sum_{k in T} lambda_k(0) * U_k = x * U = r * Y_MPK) and decrypts the authenticated DEM payload V.
func (ks *KeyStore) TPKECombineAndDecryptParsed(parsed *ParsedTPKECiphertext, verifiedShares map[int64]bls12381.G2Affine) ([]byte, bool) {
	t, _, _, _, ok := ks.selectTPKESuite()
	if !ok || parsed == nil || len(verifiedShares) < t {
		return nil, false
	}
	ids := make([]int64, 0, len(verifiedShares))
	for id := range verifiedShares {
		if id >= 0 && int(id) < ks.n {
			ids = append(ids, id)
		}
	}
	if len(ids) < t {
		return nil, false
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	ids = ids[:t]

	pts := make([]bls12381.G2Affine, t)
	for i, id := range ids {
		pts[i] = verifiedShares[id]
	}
	lambdas := lagrangeAtZero(ids)
	var kPt bls12381.G2Affine
	if _, err := kPt.MultiExp(pts, lambdas, ecc.MultiExpConfig{}); err != nil || kPt.IsInfinity() {
		return nil, false
	}

	demKey := deriveTPKEDEMKey(parsed.UBytes[:], &kPt)
	blk, err := aes.NewCipher(demKey[:])
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, false
	}
	var zeroNonce [12]byte
	plaintext, err := aead.Open(nil, zeroNonce[:], parsed.V, parsed.UBytes[:])
	if err != nil {
		return nil, false
	}
	if plaintext == nil {
		plaintext = []byte{}
	}
	return plaintext, true
}
