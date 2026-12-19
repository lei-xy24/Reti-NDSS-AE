package bls

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	SigSize    = bls12381.SizeOfG1AffineCompressed // 48 bytes
	PubKeySize = bls12381.SizeOfG2AffineCompressed // 96 bytes
)

var (
	dstMultiSig = []byte("JUMBO-BLS12381-MULTISIG-V1")
	dstPoP      = []byte("JUMBO-BLS12381-KOSK-POP-V1")
	dstThresh   = []byte("JUMBO-BLS12381-THRESHCOIN-V1")

	_, _, _, g2Gen = bls12381.Generators()
)

// QC is a compact KOSK BLS multi-signature quorum certificate consisting of
// an n-bit signer bitmap (ceil(n/8) bytes) and an aggregated 48-byte G1 signature.
type QC struct {
	Bitmap []byte
	Sig    []byte
}

func (q *QC) Clone() *QC {
	if q == nil {
		return nil
	}
	bm := make([]byte, len(q.Bitmap))
	copy(bm, q.Bitmap)
	sig := make([]byte, len(q.Sig))
	copy(sig, q.Sig)
	return &QC{Bitmap: bm, Sig: sig}
}

func BitmapLen(n int) int {
	if n <= 0 {
		return 0
	}
	return (n + 7) / 8
}

func NewBitmap(n int) []byte {
	return make([]byte, BitmapLen(n))
}

func SetSigner(bitmap []byte, idx int) {
	if idx < 0 || idx/8 >= len(bitmap) {
		return
	}
	bitmap[idx/8] |= 1 << uint(idx%8)
}

func HasSigner(bitmap []byte, idx int) bool {
	if idx < 0 || idx/8 >= len(bitmap) {
		return false
	}
	return (bitmap[idx/8] & (1 << uint(idx%8))) != 0
}

// ValidateAndCountBitmap verifies canonical length and zero padding bits >= n,
// returning (count, ok).
func ValidateAndCountBitmap(bitmap []byte, n int) (int, bool) {
	if n <= 0 || len(bitmap) != BitmapLen(n) {
		return 0, false
	}
	rem := n % 8
	if rem != 0 {
		mask := byte(0xFF) << uint(rem)
		if (bitmap[len(bitmap)-1] & mask) != 0 {
			return 0, false
		}
	}
	cnt := 0
	for i := 0; i < n; i++ {
		if HasSigner(bitmap, i) {
			cnt++
		}
	}
	return cnt, true
}

type persistedKeyFile struct {
	N             int      `json:"n"`
	NodeID        int64    `json:"nodeId"`
	CoinThreshold int      `json:"coinThreshold"`
	LowThreshold  int      `json:"lowThreshold,omitempty"`
	SecretKey     []byte   `json:"secretKey"`
	PublicKeys    [][]byte `json:"publicKeys"`
	PoPs          [][]byte `json:"pops"`
	CoinSecret    []byte   `json:"coinSecret"`
	CoinMasterPK  []byte   `json:"coinMasterPk"`
	CoinPubKeys   [][]byte `json:"coinPubKeys"`
	LowSecret     []byte   `json:"lowSecret,omitempty"`
	LowMasterPK   []byte   `json:"lowMasterPk,omitempty"`
	LowPubKeys    [][]byte `json:"lowPubKeys,omitempty"`
	TPKESecret    []byte   `json:"tpkeSecret,omitempty"`
	TPKEMasterPK  []byte   `json:"tpkeMasterPk,omitempty"`
	TPKEPubKeys   [][]byte `json:"tpkePubKeys,omitempty"`
}

// KeyStore holds a single replica's BLS12-381 multi-signature keys (for JUMBO),
// Boldyreva (n, f+1) and (n, 2f+1) Shamir threshold BLS keys (for Dumbo & common coin),
// precomputed peer G2 public keys, and faulty-signer blocklists (JUMBO Section V, Fig. 11b).
type KeyStore struct {
	n             int
	nodeID        int64
	coinThreshold int
	lowThreshold  int

	skBig   *big.Int
	pks     []bls12381.G2Affine
	pkBytes [][]byte

	coinSKBig *big.Int
	coinMPK   bls12381.G2Affine
	coinPKs   []bls12381.G2Affine

	lowSKBig *big.Int
	lowMPK   bls12381.G2Affine
	lowPKs   []bls12381.G2Affine

	tpkeThreshold int
	tpkeSKBig     *big.Int
	tpkeMPK       bls12381.G2Affine
	tpkePKs       []bls12381.G2Affine

	mu          sync.RWMutex
	sigBlocked  map[int64]bool
	coinBlocked map[int64]bool
}

func blsKeyDir(homeDir string, id int64) string {
	return filepath.Join(homeDir, "etc", "bls_key", fmt.Sprintf("%d", id))
}

func blsKeyPath(homeDir string, id int64) string {
	return filepath.Join(blsKeyDir(homeDir, id), "bls.json")
}

func hashToG1MultiSig(msg []byte) (bls12381.G1Affine, error) {
	return bls12381.HashToG1(msg, dstMultiSig)
}

func hashToG1PoP(pkBytes []byte) (bls12381.G1Affine, error) {
	return bls12381.HashToG1(pkBytes, dstPoP)
}

func hashToG1Thresh(msg []byte) (bls12381.G1Affine, error) {
	return bls12381.HashToG1(msg, dstThresh)
}

func randomNonZeroScalar() (fr.Element, *big.Int, error) {
	for {
		var s fr.Element
		if _, err := s.SetRandom(); err != nil {
			return s, nil, err
		}
		if !s.IsZero() {
			b := s.BigInt(new(big.Int))
			return s, b, nil
		}
	}
}

func evalPoly(coeffs []fr.Element, x uint64) fr.Element {
	var xEl fr.Element
	xEl.SetUint64(x)
	var acc fr.Element
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc.Mul(&acc, &xEl)
		acc.Add(&acc, &coeffs[i])
	}
	return acc
}

func generateDealerFiles(n int, coinThreshold int) ([]persistedKeyFile, error) {
	if n <= 0 {
		return nil, fmt.Errorf("invalid replica count n=%d", n)
	}
	if coinThreshold <= 0 || coinThreshold > n {
		return nil, fmt.Errorf("invalid coin threshold t=%d for n=%d", coinThreshold, n)
	}

	skScalars := make([]fr.Element, n)
	pkBytes := make([][]byte, n)
	pops := make([][]byte, n)

	for i := 0; i < n; i++ {
		s, sBig, err := randomNonZeroScalar()
		if err != nil {
			return nil, fmt.Errorf("failed to sample BLS secret key: %w", err)
		}
		skScalars[i] = s
		var pk bls12381.G2Affine
		pk.ScalarMultiplicationBase(sBig)
		pkRaw := pk.Bytes()
		pkCopy := make([]byte, PubKeySize)
		copy(pkCopy, pkRaw[:])
		pkBytes[i] = pkCopy

		hPop, err := hashToG1PoP(pkCopy)
		if err != nil {
			return nil, fmt.Errorf("failed to hash PoP: %w", err)
		}
		var pop bls12381.G1Affine
		pop.ScalarMultiplication(&hPop, sBig)
		popRaw := pop.Bytes()
		popCopy := make([]byte, SigSize)
		copy(popCopy, popRaw[:])
		pops[i] = popCopy
	}

	// Shamir polynomial of degree coinThreshold-1 over Fr for unique threshold BLS coin.
	coeffs := make([]fr.Element, coinThreshold)
	var a0Big *big.Int
	for d := 0; d < coinThreshold; d++ {
		c, cBig, err := randomNonZeroScalar()
		if err != nil {
			return nil, fmt.Errorf("failed to sample threshold polynomial coeff: %w", err)
		}
		coeffs[d] = c
		if d == 0 {
			a0Big = cBig
		}
	}

	var mpk bls12381.G2Affine
	mpk.ScalarMultiplicationBase(a0Big)
	mpkRaw := mpk.Bytes()
	mpkBytes := make([]byte, PubKeySize)
	copy(mpkBytes, mpkRaw[:])

	coinSecrets := make([][]byte, n)
	coinPubKeys := make([][]byte, n)
	for i := 0; i < n; i++ {
		share := evalPoly(coeffs, uint64(i+1))
		shareRaw := share.Bytes()
		shareCopy := make([]byte, len(shareRaw))
		copy(shareCopy, shareRaw[:])
		coinSecrets[i] = shareCopy

		shareBig := share.BigInt(new(big.Int))
		var cpk bls12381.G2Affine
		cpk.ScalarMultiplicationBase(shareBig)
		cpkRaw := cpk.Bytes()
		cpkCopy := make([]byte, PubKeySize)
		copy(cpkCopy, cpkRaw[:])
		coinPubKeys[i] = cpkCopy
	}

	// Shamir polynomial of degree lowThreshold-1 (f+1) over Fr for Boldyreva (f+1, n) threshold signatures (Dumbo PRBC).
	lowThreshold := (n-1)/3 + 1
	if lowThreshold < 1 {
		lowThreshold = 1
	}
	if lowThreshold > n {
		lowThreshold = n
	}
	lowCoeffs := make([]fr.Element, lowThreshold)
	var lowA0Big *big.Int
	for d := 0; d < lowThreshold; d++ {
		c, cBig, err := randomNonZeroScalar()
		if err != nil {
			return nil, fmt.Errorf("failed to sample low-threshold polynomial coeff: %w", err)
		}
		lowCoeffs[d] = c
		if d == 0 {
			lowA0Big = cBig
		}
	}
	var lowMPK bls12381.G2Affine
	lowMPK.ScalarMultiplicationBase(lowA0Big)
	lowMPKRaw := lowMPK.Bytes()
	lowMPKBytes := make([]byte, PubKeySize)
	copy(lowMPKBytes, lowMPKRaw[:])

	lowSecrets := make([][]byte, n)
	lowPubKeys := make([][]byte, n)
	for i := 0; i < n; i++ {
		share := evalPoly(lowCoeffs, uint64(i+1))
		shareRaw := share.Bytes()
		shareCopy := make([]byte, len(shareRaw))
		copy(shareCopy, shareRaw[:])
		lowSecrets[i] = shareCopy

		shareBig := share.BigInt(new(big.Int))
		var lpk bls12381.G2Affine
		lpk.ScalarMultiplicationBase(shareBig)
		lpkRaw := lpk.Bytes()
		lpkCopy := make([]byte, PubKeySize)
		copy(lpkCopy, lpkRaw[:])
		lowPubKeys[i] = lpkCopy
	}

	// Independent Shamir polynomial of degree lowThreshold-1 (f+1) over Fr for Baek-Zheng (f+1, n) TPKE (Dumbo §8.1 & sDumbo App. A).
	tpkeCoeffs := make([]fr.Element, lowThreshold)
	var tpkeA0Big *big.Int
	for d := 0; d < lowThreshold; d++ {
		c, cBig, err := randomNonZeroScalar()
		if err != nil {
			return nil, fmt.Errorf("failed to sample TPKE polynomial coeff: %w", err)
		}
		tpkeCoeffs[d] = c
		if d == 0 {
			tpkeA0Big = cBig
		}
	}
	var tpkeMPK bls12381.G2Affine
	tpkeMPK.ScalarMultiplicationBase(tpkeA0Big)
	tpkeMPKRaw := tpkeMPK.Bytes()
	tpkeMPKBytes := make([]byte, PubKeySize)
	copy(tpkeMPKBytes, tpkeMPKRaw[:])

	tpkeSecrets := make([][]byte, n)
	tpkePubKeys := make([][]byte, n)
	for i := 0; i < n; i++ {
		share := evalPoly(tpkeCoeffs, uint64(i+1))
		shareRaw := share.Bytes()
		shareCopy := make([]byte, len(shareRaw))
		copy(shareCopy, shareRaw[:])
		tpkeSecrets[i] = shareCopy

		shareBig := share.BigInt(new(big.Int))
		var tpk bls12381.G2Affine
		tpk.ScalarMultiplicationBase(shareBig)
		tpkRaw := tpk.Bytes()
		tpkCopy := make([]byte, PubKeySize)
		copy(tpkCopy, tpkRaw[:])
		tpkePubKeys[i] = tpkCopy
	}

	files := make([]persistedKeyFile, n)
	for i := 0; i < n; i++ {
		skRaw := skScalars[i].Bytes()
		skCopy := make([]byte, len(skRaw))
		copy(skCopy, skRaw[:])
		files[i] = persistedKeyFile{
			N:             n,
			NodeID:        int64(i),
			CoinThreshold: coinThreshold,
			LowThreshold:  lowThreshold,
			SecretKey:     skCopy,
			PublicKeys:    pkBytes,
			PoPs:          pops,
			CoinSecret:    coinSecrets[i],
			CoinMasterPK:  mpkBytes,
			CoinPubKeys:   coinPubKeys,
			LowSecret:     lowSecrets[i],
			LowMasterPK:   lowMPKBytes,
			LowPubKeys:    lowPubKeys,
			TPKESecret:    tpkeSecrets[i],
			TPKEMasterPK:  tpkeMPKBytes,
			TPKEPubKeys:   tpkePubKeys,
		}
	}
	return files, nil
}

func buildKeyStoreFromFile(pf persistedKeyFile, verifyPoPs bool) (*KeyStore, error) {
	if pf.N <= 0 || pf.NodeID < 0 || int(pf.NodeID) >= pf.N {
		return nil, fmt.Errorf("invalid persisted BLS metadata n=%d nodeID=%d", pf.N, pf.NodeID)
	}
	if pf.CoinThreshold <= 0 || pf.CoinThreshold > pf.N {
		return nil, fmt.Errorf("invalid coin threshold %d for n=%d", pf.CoinThreshold, pf.N)
	}
	if len(pf.PublicKeys) != pf.N || len(pf.PoPs) != pf.N || len(pf.CoinPubKeys) != pf.N {
		return nil, fmt.Errorf("mismatched public key array lengths for n=%d", pf.N)
	}

	var skEl fr.Element
	if err := skEl.SetBytesCanonical(pf.SecretKey); err != nil || skEl.IsZero() {
		return nil, fmt.Errorf("invalid BLS secret key scalar")
	}
	var coinEl fr.Element
	if err := coinEl.SetBytesCanonical(pf.CoinSecret); err != nil || coinEl.IsZero() {
		return nil, fmt.Errorf("invalid BLS coin secret share scalar")
	}

	var coinMPK bls12381.G2Affine
	if _, err := coinMPK.SetBytes(pf.CoinMasterPK); err != nil || coinMPK.IsInfinity() {
		return nil, fmt.Errorf("invalid BLS coin master public key: %w", err)
	}

	pks := make([]bls12381.G2Affine, pf.N)
	pkCopies := make([][]byte, pf.N)
	coinPKs := make([]bls12381.G2Affine, pf.N)

	var popHList []bls12381.G1Affine
	var popG1List []bls12381.G1Affine
	if verifyPoPs {
		popHList = make([]bls12381.G1Affine, pf.N)
		popG1List = make([]bls12381.G1Affine, pf.N)
	}

	for i := 0; i < pf.N; i++ {
		if _, err := pks[i].SetBytes(pf.PublicKeys[i]); err != nil || pks[i].IsInfinity() {
			return nil, fmt.Errorf("invalid BLS public key for replica %d: %w", i, err)
		}
		cp := make([]byte, len(pf.PublicKeys[i]))
		copy(cp, pf.PublicKeys[i])
		pkCopies[i] = cp

		if verifyPoPs {
			if _, err := popG1List[i].SetBytes(pf.PoPs[i]); err != nil || popG1List[i].IsInfinity() {
				return nil, fmt.Errorf("invalid KOSK PoP for replica %d: %w", i, err)
			}
			hPop, err := hashToG1PoP(pf.PublicKeys[i])
			if err != nil {
				return nil, fmt.Errorf("failed to hash PoP for replica %d: %w", i, err)
			}
			popHList[i] = hPop
		}

		if _, err := coinPKs[i].SetBytes(pf.CoinPubKeys[i]); err != nil || coinPKs[i].IsInfinity() {
			return nil, fmt.Errorf("invalid BLS coin public key for replica %d: %w", i, err)
		}
	}

	if verifyPoPs {
		// Batch-verify all n KOSK PoPs in a single multi-pairing using random non-zero 128-bit scalars:
		// prod_i e(r_i * H_PoP(pk_i), pk_i) * e(-sum_i r_i * pop_i, g2Gen) == 1.
		pBatch := make([]bls12381.G1Affine, pf.N+1)
		qBatch := make([]bls12381.G2Affine, pf.N+1)
		var weightedPopSum bls12381.G1Affine
		weightedPopSum.SetInfinity()
		batchReady := true
		for i := 0; i < pf.N; i++ {
			_, rBig, err := randomNonZeroScalar()
			if err != nil {
				batchReady = false
				break
			}
			// Mask to 128 bits for fast scalar multiplications while preserving 2^-128 soundness.
			r128 := new(big.Int).And(rBig, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1)))
			if r128.Sign() == 0 {
				r128.SetInt64(1)
			}
			var rH, rPop bls12381.G1Affine
			rH.ScalarMultiplication(&popHList[i], r128)
			rPop.ScalarMultiplication(&popG1List[i], r128)
			pBatch[i] = rH
			qBatch[i] = pks[i]
			weightedPopSum.Add(&weightedPopSum, &rPop)
		}
		batchOK := false
		if batchReady {
			var negSum bls12381.G1Affine
			negSum.Neg(&weightedPopSum)
			pBatch[pf.N] = negSum
			qBatch[pf.N] = g2Gen
			if ok, err := bls12381.PairingCheck(pBatch, qBatch); err == nil && ok {
				batchOK = true
			}
		}
		if !batchOK {
			for i := 0; i < pf.N; i++ {
				var negPop bls12381.G1Affine
				negPop.Neg(&popG1List[i])
				ok, err := bls12381.PairingCheck(
					[]bls12381.G1Affine{popHList[i], negPop},
					[]bls12381.G2Affine{pks[i], g2Gen},
				)
				if err != nil || !ok {
					return nil, fmt.Errorf("KOSK PoP verification failed for replica %d", i)
				}
			}
		}
	}

	var lowThreshold int
	var lowSKBig *big.Int
	var lowMPK bls12381.G2Affine
	var lowPKs []bls12381.G2Affine
	if pf.LowThreshold > 0 && len(pf.LowSecret) > 0 && len(pf.LowMasterPK) > 0 && len(pf.LowPubKeys) == pf.N {
		var lowEl fr.Element
		if err := lowEl.SetBytesCanonical(pf.LowSecret); err != nil || lowEl.IsZero() {
			return nil, fmt.Errorf("invalid BLS low-threshold secret share scalar")
		}
		if _, err := lowMPK.SetBytes(pf.LowMasterPK); err != nil || lowMPK.IsInfinity() {
			return nil, fmt.Errorf("invalid BLS low-threshold master public key: %w", err)
		}
		lowPKs = make([]bls12381.G2Affine, pf.N)
		for i := 0; i < pf.N; i++ {
			if _, err := lowPKs[i].SetBytes(pf.LowPubKeys[i]); err != nil || lowPKs[i].IsInfinity() {
				return nil, fmt.Errorf("invalid BLS low-threshold public key for replica %d: %w", i, err)
			}
		}
		lowThreshold = pf.LowThreshold
		lowSKBig = lowEl.BigInt(new(big.Int))
	}

	var tpkeThreshold int
	var tpkeSKBig *big.Int
	var tpkeMPK bls12381.G2Affine
	var tpkePKs []bls12381.G2Affine
	if lowThreshold > 0 && len(pf.TPKESecret) > 0 && len(pf.TPKEMasterPK) > 0 && len(pf.TPKEPubKeys) == pf.N {
		var tpkeEl fr.Element
		if err := tpkeEl.SetBytesCanonical(pf.TPKESecret); err != nil || tpkeEl.IsZero() {
			return nil, fmt.Errorf("invalid BLS TPKE secret share scalar")
		}
		if _, err := tpkeMPK.SetBytes(pf.TPKEMasterPK); err != nil || tpkeMPK.IsInfinity() {
			return nil, fmt.Errorf("invalid BLS TPKE master public key: %w", err)
		}
		tpkePKs = make([]bls12381.G2Affine, pf.N)
		for i := 0; i < pf.N; i++ {
			if _, err := tpkePKs[i].SetBytes(pf.TPKEPubKeys[i]); err != nil || tpkePKs[i].IsInfinity() {
				return nil, fmt.Errorf("invalid BLS TPKE public key for replica %d: %w", i, err)
			}
		}
		tpkeThreshold = lowThreshold
		tpkeSKBig = tpkeEl.BigInt(new(big.Int))
	} else if lowThreshold > 0 && lowSKBig != nil && len(lowPKs) == pf.N {
		// Backwards-compatible fallback for older bls.json files generated prior to dedicated TPKE fields.
		tpkeThreshold = lowThreshold
		tpkeSKBig = lowSKBig
		tpkeMPK = lowMPK
		tpkePKs = lowPKs
	}

	return &KeyStore{
		n:             pf.N,
		nodeID:        pf.NodeID,
		coinThreshold: pf.CoinThreshold,
		lowThreshold:  lowThreshold,
		skBig:         skEl.BigInt(new(big.Int)),
		pks:           pks,
		pkBytes:       pkCopies,
		coinSKBig:     coinEl.BigInt(new(big.Int)),
		coinMPK:       coinMPK,
		coinPKs:       coinPKs,
		lowSKBig:      lowSKBig,
		lowMPK:        lowMPK,
		lowPKs:        lowPKs,
		tpkeThreshold: tpkeThreshold,
		tpkeSKBig:     tpkeSKBig,
		tpkeMPK:       tpkeMPK,
		tpkePKs:       tpkePKs,
		sigBlocked:    make(map[int64]bool),
		coinBlocked:   make(map[int64]bool),
	}, nil
}

// SaveDealerKeys generates KOSK BLS12-381 multi-signature keys and (n, coinThreshold)
// threshold coin keys, saving each replica's key file to <homeDir>/etc/bls_key/<id>/bls.json.
func SaveDealerKeys(homeDir string, n int, coinThreshold int) error {
	files, err := generateDealerFiles(n, coinThreshold)
	if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		dir := blsKeyDir(homeDir, int64(i))
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create %s: %w", dir, err)
		}
		raw, err := json.Marshal(files[i])
		if err != nil {
			return fmt.Errorf("failed to marshal BLS keys for %d: %w", i, err)
		}
		if err := os.WriteFile(blsKeyPath(homeDir, int64(i)), raw, 0600); err != nil {
			return fmt.Errorf("failed to write BLS keys for %d: %w", i, err)
		}
	}
	return nil
}

// HasKeyFile checks whether <homeDir>/etc/bls_key/<nodeID>/bls.json exists on disk.
func HasKeyFile(homeDir string, nodeID int64) bool {
	_, err := os.Stat(blsKeyPath(homeDir, nodeID))
	return err == nil
}

// LoadKeyStore loads and verifies KOSK PoPs for replica nodeID's BLS key file.
func LoadKeyStore(homeDir string, nodeID int64) (*KeyStore, error) {
	path := blsKeyPath(homeDir, nodeID)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", path, err)
	}
	var pf persistedKeyFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", path, err)
	}
	if pf.NodeID != nodeID {
		return nil, fmt.Errorf("BLS key file nodeID mismatch: got %d, want %d", pf.NodeID, nodeID)
	}
	return buildKeyStoreFromFile(pf, true)
}

// NewInMemoryKeyStores creates n verified KeyStore instances directly in memory for unit tests.
func NewInMemoryKeyStores(n int, coinThreshold int) []*KeyStore {
	files, err := generateDealerFiles(n, coinThreshold)
	if err != nil {
		panic(fmt.Sprintf("bls.NewInMemoryKeyStores failed: %v", err))
	}
	stores := make([]*KeyStore, n)
	for i := 0; i < n; i++ {
		ks, err := buildKeyStoreFromFile(files[i], i == 0)
		if err != nil {
			panic(fmt.Sprintf("bls.NewInMemoryKeyStores build %d failed: %v", i, err))
		}
		stores[i] = ks
	}
	return stores
}

func (ks *KeyStore) NumReplicas() int {
	if ks == nil {
		return 0
	}
	return ks.n
}

func (ks *KeyStore) NodeID() int64 {
	if ks == nil {
		return -1
	}
	return ks.nodeID
}

func (ks *KeyStore) CoinThreshold() int {
	if ks == nil {
		return 0
	}
	return ks.coinThreshold
}

func (ks *KeyStore) IsBlocked(signerID int64) bool {
	if ks == nil {
		return false
	}
	ks.mu.RLock()
	b := ks.sigBlocked[signerID]
	ks.mu.RUnlock()
	return b
}

func (ks *KeyStore) BlockSigner(signerID int64) {
	if ks == nil || signerID == ks.nodeID {
		return
	}
	ks.mu.Lock()
	ks.sigBlocked[signerID] = true
	ks.mu.Unlock()
}

func (ks *KeyStore) BlockedSigners() []int64 {
	if ks == nil {
		return nil
	}
	ks.mu.RLock()
	out := make([]int64, 0, len(ks.sigBlocked))
	for id := range ks.sigBlocked {
		out = append(out, id)
	}
	ks.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (ks *KeyStore) isCoinBlocked(signerID int64) bool {
	ks.mu.RLock()
	b := ks.coinBlocked[signerID]
	ks.mu.RUnlock()
	return b
}

func (ks *KeyStore) blockCoinSigner(signerID int64) {
	if signerID == ks.nodeID {
		return
	}
	ks.mu.Lock()
	ks.coinBlocked[signerID] = true
	ks.mu.Unlock()
}

// Sign computes this replica's 48-byte KOSK BLS signature share on msg.
func (ks *KeyStore) Sign(msg []byte) []byte {
	if ks == nil || len(msg) == 0 {
		return nil
	}
	h, err := hashToG1MultiSig(msg)
	if err != nil {
		return nil
	}
	var sig bls12381.G1Affine
	sig.ScalarMultiplication(&h, ks.skBig)
	raw := sig.Bytes()
	out := make([]byte, SigSize)
	copy(out, raw[:])
	return out
}

// VerifyShare verifies an individual 48-byte signature share from signerID on msg.
func (ks *KeyStore) VerifyShare(signerID int64, msg []byte, sigBytes []byte) bool {
	if ks == nil || signerID < 0 || int(signerID) >= ks.n || len(msg) == 0 || len(sigBytes) != SigSize {
		return false
	}
	var sig bls12381.G1Affine
	if _, err := sig.SetBytes(sigBytes); err != nil || sig.IsInfinity() {
		return false
	}
	h, err := hashToG1MultiSig(msg)
	if err != nil {
		return false
	}
	return verifyG1Pairing(&h, &ks.pks[int(signerID)], &sig)
}

func verifyG1Pairing(h *bls12381.G1Affine, pk *bls12381.G2Affine, sig *bls12381.G1Affine) bool {
	var negSig bls12381.G1Affine
	negSig.Neg(sig)
	ok, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{*h, negSig},
		[]bls12381.G2Affine{*pk, g2Gen},
	)
	return err == nil && ok
}

// TryAggregateQC implements JUMBO Section V (Fig. 11b) optimistic batch-verify aggregation
// with a faulty-signer blocklist:
//   1. Excludes any signer already present in ks.sigBlocked.
//   2. Optimistically sums `threshold` unverified shares in G1 and verifies the aggregate
//      in 2 pairings without verifying individual shares.
//   3. Only if batch verification fails, verifies individual shares, adds faulty signers to
//      ks.sigBlocked, returns them in `evicted`, and completes aggregation if >= threshold
//      valid shares remain.
func (ks *KeyStore) TryAggregateQC(msg []byte, threshold int, shares map[int64][]byte) (*QC, []int64, bool) {
	if ks == nil || len(msg) == 0 || threshold <= 0 || threshold > ks.n || len(shares) < threshold {
		return nil, nil, false
	}

	candidates := make([]int64, 0, len(shares))
	for id, raw := range shares {
		if id < 0 || int(id) >= ks.n || len(raw) != SigSize {
			if id >= 0 && int(id) < ks.n {
				ks.BlockSigner(id)
			}
			continue
		}
		if ks.IsBlocked(id) {
			continue
		}
		candidates = append(candidates, id)
	}
	if len(candidates) < threshold {
		return nil, nil, false
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i] < candidates[j] })

	h, err := hashToG1MultiSig(msg)
	if err != nil {
		return nil, nil, false
	}

	// Parse candidate points up front; malformed curve encodings are evicted immediately.
	validEncodedIDs := make([]int64, 0, len(candidates))
	parsedSigs := make([]bls12381.G1Affine, 0, len(candidates))
	var evicted []int64

	for _, id := range candidates {
		var pt bls12381.G1Affine
		if _, err := pt.SetBytes(shares[id]); err != nil || pt.IsInfinity() {
			ks.BlockSigner(id)
			evicted = append(evicted, id)
			continue
		}
		validEncodedIDs = append(validEncodedIDs, id)
		parsedSigs = append(parsedSigs, pt)
	}
	if len(validEncodedIDs) < threshold {
		return nil, evicted, false
	}

	// Optimistic batch check on the first `threshold` candidates (2 pairings total).
	var aggSig bls12381.G1Affine
	var aggPK bls12381.G2Affine
	aggSig.SetInfinity()
	aggPK.SetInfinity()
	bitmap := NewBitmap(ks.n)

	for i := 0; i < threshold; i++ {
		id := int(validEncodedIDs[i])
		aggSig.Add(&aggSig, &parsedSigs[i])
		aggPK.Add(&aggPK, &ks.pks[id])
		SetSigner(bitmap, id)
	}

	if !aggSig.IsInfinity() && !aggPK.IsInfinity() && verifyG1Pairing(&h, &aggPK, &aggSig) {
		raw := aggSig.Bytes()
		sigOut := make([]byte, SigSize)
		copy(sigOut, raw[:])
		return &QC{Bitmap: bitmap, Sig: sigOut}, evicted, true
	}

	// Fallback: identify faulty signers among all candidates, add them to blocklist,
	// and aggregate if at least `threshold` valid shares are available.
	var verifiedSig bls12381.G1Affine
	verifiedSig.SetInfinity()
	verifiedBitmap := NewBitmap(ks.n)
	verifiedCount := 0

	for i, id := range validEncodedIDs {
		if verifyG1Pairing(&h, &ks.pks[int(id)], &parsedSigs[i]) {
			if verifiedCount < threshold {
				verifiedSig.Add(&verifiedSig, &parsedSigs[i])
				SetSigner(verifiedBitmap, int(id))
				verifiedCount++
			}
		} else {
			ks.BlockSigner(id)
			evicted = append(evicted, id)
		}
	}

	if verifiedCount < threshold {
		return nil, evicted, false
	}
	raw := verifiedSig.Bytes()
	sigOut := make([]byte, SigSize)
	copy(sigOut, raw[:])
	return &QC{Bitmap: verifiedBitmap, Sig: sigOut}, evicted, true
}

// VerifyQC verifies a KOSK BLS multi-signature QC with >= threshold signers in 2 pairings.
func (ks *KeyStore) VerifyQC(msg []byte, threshold int, qc *QC) bool {
	if ks == nil || qc == nil || len(msg) == 0 || threshold <= 0 || threshold > ks.n || len(qc.Sig) != SigSize {
		return false
	}
	cnt, ok := ValidateAndCountBitmap(qc.Bitmap, ks.n)
	if !ok || cnt < threshold {
		return false
	}
	var sig bls12381.G1Affine
	if _, err := sig.SetBytes(qc.Sig); err != nil || sig.IsInfinity() {
		return false
	}
	var aggPK bls12381.G2Affine
	aggPK.SetInfinity()
	for i := 0; i < ks.n; i++ {
		if HasSigner(qc.Bitmap, i) {
			aggPK.Add(&aggPK, &ks.pks[i])
		}
	}
	if aggPK.IsInfinity() {
		return false
	}
	h, err := hashToG1MultiSig(msg)
	if err != nil {
		return false
	}
	return verifyG1Pairing(&h, &aggPK, &sig)
}

// AggregateMultiQC compresses a vector of QCs across different messages into per-QC bitmaps
// plus ONE single 48-byte G1 signature (JUMBO Section V, Fig. 13).
// Entries in qcs may be nil (representing slot == 0 / empty certificate).
func AggregateMultiQC(qcs []*QC) ([][]byte, []byte, error) {
	bitmaps := make([][]byte, len(qcs))
	var sumSig bls12381.G1Affine
	sumSig.SetInfinity()
	active := 0

	for i, qc := range qcs {
		if qc == nil {
			continue
		}
		if len(qc.Sig) != SigSize {
			return nil, nil, fmt.Errorf("invalid QC signature size at index %d", i)
		}
		var pt bls12381.G1Affine
		if _, err := pt.SetBytes(qc.Sig); err != nil || pt.IsInfinity() {
			return nil, nil, fmt.Errorf("invalid QC G1 point at index %d: %w", i, err)
		}
		sumSig.Add(&sumSig, &pt)
		bm := make([]byte, len(qc.Bitmap))
		copy(bm, qc.Bitmap)
		bitmaps[i] = bm
		active++
	}

	if active == 0 {
		return bitmaps, nil, nil
	}
	if sumSig.IsInfinity() {
		return nil, nil, fmt.Errorf("aggregated multi-QC signature is point at infinity")
	}
	raw := sumSig.Bytes()
	sigOut := make([]byte, SigSize)
	copy(sigOut, raw[:])
	return bitmaps, sigOut, nil
}

// VerifyMultiQC verifies a compressed vector of QCs across distinct messages using a single
// multi-pairing check (JUMBO Section V, Fig. 13).
// Nil entries in msgs indicate inactive chains (e.g. slot == 0), for which bitmaps[k] must be empty.
func (ks *KeyStore) VerifyMultiQC(msgs [][]byte, threshold int, bitmaps [][]byte, aggSig []byte) bool {
	if ks == nil || threshold <= 0 || threshold > ks.n || len(msgs) != len(bitmaps) {
		return false
	}

	pList := make([]bls12381.G1Affine, 0, len(msgs)+1)
	qList := make([]bls12381.G2Affine, 0, len(msgs)+1)
	seenMsgs := make(map[string]struct{}, len(msgs))
	active := 0

	for k := 0; k < len(msgs); k++ {
		if len(msgs[k]) == 0 {
			if len(bitmaps[k]) != 0 {
				return false
			}
			continue
		}
		msgKey := string(msgs[k])
		if _, dup := seenMsgs[msgKey]; dup {
			// Enforce distinct messages in KOSK multi-message aggregation.
			return false
		}
		seenMsgs[msgKey] = struct{}{}

		cnt, ok := ValidateAndCountBitmap(bitmaps[k], ks.n)
		if !ok || cnt < threshold {
			return false
		}
		var aggPK bls12381.G2Affine
		aggPK.SetInfinity()
		for j := 0; j < ks.n; j++ {
			if HasSigner(bitmaps[k], j) {
				aggPK.Add(&aggPK, &ks.pks[j])
			}
		}
		if aggPK.IsInfinity() {
			return false
		}
		h, err := hashToG1MultiSig(msgs[k])
		if err != nil {
			return false
		}
		pList = append(pList, h)
		qList = append(qList, aggPK)
		active++
	}

	if active == 0 {
		return len(aggSig) == 0
	}
	if len(aggSig) != SigSize {
		return false
	}
	var sig bls12381.G1Affine
	if _, err := sig.SetBytes(aggSig); err != nil || sig.IsInfinity() {
		return false
	}
	var negSig bls12381.G1Affine
	negSig.Neg(&sig)
	pList = append(pList, negSig)
	qList = append(qList, g2Gen)

	ok, err := bls12381.PairingCheck(pList, qList)
	return err == nil && ok
}

// --- Unique (n, 2f+1) Shamir Threshold BLS Coin for sMVBA Leader Election ---

// CoinSignShare computes this replica's 48-byte threshold BLS coin share on input.
func (ks *KeyStore) CoinSignShare(input []byte) []byte {
	if ks == nil || len(input) == 0 {
		return nil
	}
	h, err := hashToG1Thresh(input)
	if err != nil {
		return nil
	}
	var sh bls12381.G1Affine
	sh.ScalarMultiplication(&h, ks.coinSKBig)
	raw := sh.Bytes()
	out := make([]byte, SigSize)
	copy(out, raw[:])
	return out
}

// CoinVerifyShare verifies an individual threshold BLS coin share from signerID.
func (ks *KeyStore) CoinVerifyShare(signerID int64, input []byte, shareBytes []byte) bool {
	if ks == nil || signerID < 0 || int(signerID) >= ks.n || len(input) == 0 || len(shareBytes) != SigSize {
		return false
	}
	var sh bls12381.G1Affine
	if _, err := sh.SetBytes(shareBytes); err != nil || sh.IsInfinity() {
		return false
	}
	h, err := hashToG1Thresh(input)
	if err != nil {
		return false
	}
	return verifyG1Pairing(&h, &ks.coinPKs[int(signerID)], &sh)
}

func lagrangeAtZero(ids []int64) []fr.Element {
	t := len(ids)
	xs := make([]fr.Element, t)
	for i, id := range ids {
		xs[i].SetUint64(uint64(id + 1))
	}
	lambdas := make([]fr.Element, t)
	for i := 0; i < t; i++ {
		var num, den, diff fr.Element
		num.SetOne()
		den.SetOne()
		for j := 0; j < t; j++ {
			if i == j {
				continue
			}
			// (0 - x_j) / (x_i - x_j) == x_j / (x_j - x_i)
			num.Mul(&num, &xs[j])
			diff.Sub(&xs[j], &xs[i])
			den.Mul(&den, &diff)
		}
		den.Inverse(&den)
		lambdas[i].Mul(&num, &den)
	}
	return lambdas
}

// TryCombineCoin combines ks.coinThreshold (2f+1) threshold BLS coin shares into
// a unique deterministic 32-byte SHA-256 coin digest (plus leader = digest % n).
// Uses optimistic 2-pairing verification against CoinMPK with faulty-signer fallback.
func (ks *KeyStore) TryCombineCoin(input []byte, shares map[int64][]byte) ([]byte, int, []int64, bool) {
	if ks == nil || len(input) == 0 || len(shares) < ks.coinThreshold {
		return nil, -1, nil, false
	}

	candidates := make([]int64, 0, len(shares))
	for id, raw := range shares {
		if id < 0 || int(id) >= ks.n || len(raw) != SigSize {
			if id >= 0 && int(id) < ks.n {
				ks.blockCoinSigner(id)
			}
			continue
		}
		if ks.isCoinBlocked(id) {
			continue
		}
		candidates = append(candidates, id)
	}
	if len(candidates) < ks.coinThreshold {
		return nil, -1, nil, false
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i] < candidates[j] })

	h, err := hashToG1Thresh(input)
	if err != nil {
		return nil, -1, nil, false
	}

	validIDs := make([]int64, 0, len(candidates))
	pts := make([]bls12381.G1Affine, 0, len(candidates))
	var evicted []int64

	for _, id := range candidates {
		var pt bls12381.G1Affine
		if _, err := pt.SetBytes(shares[id]); err != nil || pt.IsInfinity() {
			ks.blockCoinSigner(id)
			evicted = append(evicted, id)
			continue
		}
		validIDs = append(validIDs, id)
		pts = append(pts, pt)
	}
	if len(validIDs) < ks.coinThreshold {
		return nil, -1, evicted, false
	}

	t := ks.coinThreshold
	lambdas := lagrangeAtZero(validIDs[:t])
	var combined bls12381.G1Affine
	if _, err := combined.MultiExp(pts[:t], lambdas, ecc.MultiExpConfig{}); err == nil &&
		!combined.IsInfinity() && verifyG1Pairing(&h, &ks.coinMPK, &combined) {
		raw := combined.Bytes()
		sum := sha256.Sum256(raw[:])
		leader := int(binary.BigEndian.Uint64(sum[:8]) % uint64(ks.n))
		return sum[:], leader, evicted, true
	}

	// Fallback: verify individual coin shares and evict invalid signers.
	verifiedIDs := make([]int64, 0, t)
	verifiedPts := make([]bls12381.G1Affine, 0, t)
	for i, id := range validIDs {
		if verifyG1Pairing(&h, &ks.coinPKs[int(id)], &pts[i]) {
			if len(verifiedIDs) < t {
				verifiedIDs = append(verifiedIDs, id)
				verifiedPts = append(verifiedPts, pts[i])
			}
		} else {
			ks.blockCoinSigner(id)
			evicted = append(evicted, id)
		}
	}
	if len(verifiedIDs) < t {
		return nil, -1, evicted, false
	}

	lambdas = lagrangeAtZero(verifiedIDs)
	if _, err := combined.MultiExp(verifiedPts, lambdas, ecc.MultiExpConfig{}); err != nil ||
		combined.IsInfinity() || !verifyG1Pairing(&h, &ks.coinMPK, &combined) {
		return nil, -1, evicted, false
	}
	raw := combined.Bytes()
	sum := sha256.Sum256(raw[:])
	leader := int(binary.BigEndian.Uint64(sum[:8]) % uint64(ks.n))
	return sum[:], leader, evicted, true
}

// CombineVerifiedCoin interpolates ks.coinThreshold (2f+1) ALREADY individually verified
// threshold BLS coin shares into the unique SHA-256 coin digest and leader in [0..n-1]
// (matching sDumbo Algorithm 7 & Section VI "our tests verify all signatures").
func (ks *KeyStore) CombineVerifiedCoin(input []byte, verifiedShares map[int64][]byte) ([]byte, int, bool) {
	if ks == nil || len(input) == 0 || len(verifiedShares) < ks.coinThreshold {
		return nil, -1, false
	}
	ids := make([]int64, 0, len(verifiedShares))
	for id, raw := range verifiedShares {
		if id >= 0 && int(id) < ks.n && len(raw) == SigSize {
			ids = append(ids, id)
		}
	}
	if len(ids) < ks.coinThreshold {
		return nil, -1, false
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	ids = ids[:ks.coinThreshold]

	pts := make([]bls12381.G1Affine, ks.coinThreshold)
	for i, id := range ids {
		if _, err := pts[i].SetBytes(verifiedShares[id]); err != nil || pts[i].IsInfinity() {
			return nil, -1, false
		}
	}
	h, err := hashToG1Thresh(input)
	if err != nil {
		return nil, -1, false
	}
	lambdas := lagrangeAtZero(ids)
	var combined bls12381.G1Affine
	if _, err := combined.MultiExp(pts, lambdas, ecc.MultiExpConfig{}); err != nil ||
		combined.IsInfinity() || !verifyG1Pairing(&h, &ks.coinMPK, &combined) {
		return nil, -1, false
	}
	raw := combined.Bytes()
	sum := sha256.Sum256(raw[:])
	leader := int(binary.BigEndian.Uint64(sum[:8]) % uint64(ks.n))
	return sum[:], leader, true
}

// --- Boldyreva (t, n) Shamir Threshold BLS Signatures for Dumbo (CCS '20 Alg. 2 & Alg. 6) ---

func (ks *KeyStore) selectThresholdSuite(threshold int) (*big.Int, *bls12381.G2Affine, []bls12381.G2Affine, bool) {
	if ks == nil {
		return nil, nil, nil, false
	}
	if threshold == ks.coinThreshold && ks.coinSKBig != nil && len(ks.coinPKs) == ks.n {
		return ks.coinSKBig, &ks.coinMPK, ks.coinPKs, true
	}
	if threshold == ks.lowThreshold && ks.lowSKBig != nil && len(ks.lowPKs) == ks.n {
		return ks.lowSKBig, &ks.lowMPK, ks.lowPKs, true
	}
	return nil, nil, nil, false
}

// ThreshSignShare computes SigShare_t(sk_i, msg) under Boldyreva's (t, n) Shamir threshold BLS scheme.
func (ks *KeyStore) ThreshSignShare(threshold int, msg []byte) []byte {
	sk, _, _, ok := ks.selectThresholdSuite(threshold)
	if !ok || len(msg) == 0 {
		return nil
	}
	h, err := hashToG1Thresh(msg)
	if err != nil {
		return nil
	}
	var sh bls12381.G1Affine
	sh.ScalarMultiplication(&h, sk)
	raw := sh.Bytes()
	out := make([]byte, SigSize)
	copy(out, raw[:])
	return out
}

// ThreshVerifyShare verifies ShareVerify_t(msg, (signerID, shareBytes)) via a 2-pairing check.
func (ks *KeyStore) ThreshVerifyShare(threshold int, signerID int64, msg []byte, shareBytes []byte) bool {
	_, _, pks, ok := ks.selectThresholdSuite(threshold)
	if !ok || signerID < 0 || int(signerID) >= ks.n || len(msg) == 0 || len(shareBytes) != SigSize {
		return false
	}
	var sh bls12381.G1Affine
	if _, err := sh.SetBytes(shareBytes); err != nil || sh.IsInfinity() {
		return false
	}
	h, err := hashToG1Thresh(msg)
	if err != nil {
		return false
	}
	return verifyG1Pairing(&h, &pks[int(signerID)], &sh)
}

// ThreshCombine interpolates `threshold` verified shares via Lagrange interpolation in G1
// to form a 48-byte Boldyreva threshold signature (Combine_t).
func (ks *KeyStore) ThreshCombine(threshold int, msg []byte, verifiedShares map[int64][]byte) (*QC, bool) {
	_, mpk, _, ok := ks.selectThresholdSuite(threshold)
	if !ok || len(msg) == 0 || len(verifiedShares) < threshold {
		return nil, false
	}
	ids := make([]int64, 0, len(verifiedShares))
	for id, raw := range verifiedShares {
		if id >= 0 && int(id) < ks.n && len(raw) == SigSize {
			ids = append(ids, id)
		}
	}
	if len(ids) < threshold {
		return nil, false
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	ids = ids[:threshold]

	pts := make([]bls12381.G1Affine, threshold)
	bitmap := NewBitmap(ks.n)
	for i, id := range ids {
		if _, err := pts[i].SetBytes(verifiedShares[id]); err != nil || pts[i].IsInfinity() {
			return nil, false
		}
		SetSigner(bitmap, int(id))
	}
	h, err := hashToG1Thresh(msg)
	if err != nil {
		return nil, false
	}
	lambdas := lagrangeAtZero(ids)
	var combined bls12381.G1Affine
	if _, err := combined.MultiExp(pts, lambdas, ecc.MultiExpConfig{}); err != nil ||
		combined.IsInfinity() || !verifyG1Pairing(&h, mpk, &combined) {
		return nil, false
	}
	raw := combined.Bytes()
	sigOut := make([]byte, SigSize)
	copy(sigOut, raw[:])
	return &QC{Bitmap: bitmap, Sig: sigOut}, true
}

// ThreshVerifyQC verifies Verify_t(msg, qc) against the (t, n) master public key in 2 pairings.
func (ks *KeyStore) ThreshVerifyQC(threshold int, msg []byte, qc *QC) bool {
	_, mpk, _, ok := ks.selectThresholdSuite(threshold)
	if !ok || qc == nil || len(msg) == 0 || len(qc.Sig) != SigSize {
		return false
	}
	var sig bls12381.G1Affine
	if _, err := sig.SetBytes(qc.Sig); err != nil || sig.IsInfinity() {
		return false
	}
	h, err := hashToG1Thresh(msg)
	if err != nil {
		return false
	}
	return verifyG1Pairing(&h, mpk, &sig)
}

// --- Canonical Domain-Separated Protocol Signing Payloads ---

func FormatPRBCDoneMsg(epoch int, sender int64, valHash []byte) []byte {
	const tag = "DUMBO-PRBC-DONE:"
	buf := make([]byte, len(tag)+16+len(valHash))
	copy(buf, tag)
	off := len(tag)
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(epoch))
	binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(sender))
	copy(buf[off+16:], valHash)
	return buf
}

func FormatPBMsg(domain string, instanceID int, view int, sender int64, step int, valHash []byte) []byte {
	var b bytes.Buffer
	b.Grow(len(domain) + 33 + len(valHash))
	b.WriteString(domain)
	b.WriteByte(':')
	var hdr [32]byte
	binary.BigEndian.PutUint64(hdr[0:8], uint64(instanceID))
	binary.BigEndian.PutUint64(hdr[8:16], uint64(view))
	binary.BigEndian.PutUint64(hdr[16:24], uint64(sender))
	binary.BigEndian.PutUint64(hdr[24:32], uint64(step))
	b.Write(hdr[:])
	b.Write(valHash)
	return b.Bytes()
}

func FormatSMVBAPreVoteNoMsg(instanceID int, view int, leader int64) []byte {
	const tag = "SMVBA-PV-NO:"
	buf := make([]byte, len(tag)+24)
	copy(buf, tag)
	off := len(tag)
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(instanceID))
	binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(view))
	binary.BigEndian.PutUint64(buf[off+16:off+24], uint64(leader))
	return buf
}

func FormatSMVBAVoteNoMsg(instanceID int, view int, leader int64) []byte {
	const tag = "SMVBA-UNLOCKED:"
	buf := make([]byte, len(tag)+24)
	copy(buf, tag)
	off := len(tag)
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(instanceID))
	binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(view))
	binary.BigEndian.PutUint64(buf[off+16:off+24], uint64(leader))
	return buf
}

func FormatSMVBACoinMsg(instanceID int, view int) []byte {
	const tag = "SMVBA-COIN:"
	buf := make([]byte, len(tag)+16)
	copy(buf, tag)
	off := len(tag)
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(instanceID))
	binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(view))
	return buf
}

func FormatQCBroadcastMsg(sender int64, slot int, digest []byte) []byte {
	const tag = "NG-QCBC:"
	buf := make([]byte, len(tag)+16+len(digest))
	copy(buf, tag)
	off := len(tag)
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(sender))
	binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(slot))
	copy(buf[off+16:], digest)
	return buf
}

func FormatAPDBStoredMsg(epoch int, dealer int64, root []byte) []byte {
	const tag = "JUMBO-APDB-STORED:"
	buf := make([]byte, len(tag)+16+len(root))
	copy(buf, tag)
	off := len(tag)
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(epoch))
	binary.BigEndian.PutUint64(buf[off+8:off+16], uint64(dealer))
	copy(buf[off+16:], root)
	return buf
}
