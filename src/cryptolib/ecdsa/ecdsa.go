package ecdsa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"bftlib/src/cryptolib/bls"
	"sort"
)

type persistedECDSAKey struct {
	SelfID  int64             `json:"self_id"`
	PrivD   []byte            `json:"priv_d"`
	PubKeys map[int64][]byte  `json:"pub_keys"`
}

// KeyStore holds a replica's Bulletin-PKI P-256 ECDSA private key and all replicas' public keys.
// Used exclusively for equivocation detection in APID (Reti-MVBA and Reti-BFT).
type KeyStore struct {
	selfID  int64
	priv    *ecdsa.PrivateKey
	pubKeys map[int64]*ecdsa.PublicKey
}

func keyDir(homeDir string, id int64) string {
	return filepath.Join(homeDir, "etc", "ecdsa_key", fmt.Sprintf("%d", id))
}

func keyFilePath(homeDir string, id int64) string {
	return filepath.Join(keyDir(homeDir, id), "ecdsa.json")
}

// HasKeyFile reports whether an ECDSA key file exists on disk for replica id.
func HasKeyFile(homeDir string, id int64) bool {
	if homeDir == "" {
		return false
	}
	st, err := os.Stat(keyFilePath(homeDir, id))
	return err == nil && !st.IsDir()
}

func marshalPubKey(pub *ecdsa.PublicKey) []byte {
	// Uncompressed SEC1 encoding: 0x04 || X (32B) || Y (32B) = 65 bytes.
	buf := make([]byte, 65)
	buf[0] = 0x04
	pub.X.FillBytes(buf[1:33])
	pub.Y.FillBytes(buf[33:65])
	return buf
}

func unmarshalPubKey(raw []byte) (*ecdsa.PublicKey, error) {
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, fmt.Errorf("invalid P-256 uncompressed public key length/header")
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(raw[1:33])
	y := new(big.Int).SetBytes(raw[33:65])
	if x.Sign() <= 0 || y.Sign() <= 0 || x.Cmp(curve.Params().P) >= 0 || y.Cmp(curve.Params().P) >= 0 {
		return nil, fmt.Errorf("P-256 public key coordinates out of field range")
	}
	if !curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("point is not on P-256 curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// SaveDealerKeys generates n independent Bulletin-PKI P-256 ECDSA key pairs and writes them to etc/ecdsa_key/<id>/ecdsa.json.
func SaveDealerKeys(homeDir string, n int) error {
	if n <= 0 {
		return fmt.Errorf("invalid replica count n=%d", n)
	}
	curve := elliptic.P256()
	privs := make([]*ecdsa.PrivateKey, n)
	pubsRaw := make(map[int64][]byte, n)
	for i := 0; i < n; i++ {
		sk, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return fmt.Errorf("failed to generate P-256 key for replica %d: %w", i, err)
		}
		privs[i] = sk
		pubsRaw[int64(i)] = marshalPubKey(&sk.PublicKey)
	}
	for i := 0; i < n; i++ {
		dir := keyDir(homeDir, int64(i))
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create ECDSA key dir %s: %w", dir, err)
		}
		dBytes := make([]byte, 32)
		privs[i].D.FillBytes(dBytes)
		rec := persistedECDSAKey{
			SelfID:  int64(i),
			PrivD:   dBytes,
			PubKeys: pubsRaw,
		}
		data, err := json.Marshal(rec)
		if err != nil {
			return fmt.Errorf("failed to marshal ECDSA key for %d: %w", i, err)
		}
		if err := os.WriteFile(keyFilePath(homeDir, int64(i)), data, 0600); err != nil {
			return fmt.Errorf("failed to write ECDSA key for %d: %w", i, err)
		}
	}
	return nil
}

// LoadKeyStore loads replica selfID's ECDSA private key and peer public keys from disk.
func LoadKeyStore(homeDir string, selfID int64) (*KeyStore, error) {
	raw, err := os.ReadFile(keyFilePath(homeDir, selfID))
	if err != nil {
		return nil, fmt.Errorf("failed to read ECDSA key for replica %d: %w", selfID, err)
	}
	var rec persistedECDSAKey
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("failed to unmarshal ECDSA key for replica %d: %w", selfID, err)
	}
	if len(rec.PrivD) != 32 {
		return nil, fmt.Errorf("invalid P-256 private key scalar length for replica %d", selfID)
	}
	pubs := make(map[int64]*ecdsa.PublicKey, len(rec.PubKeys))
	for id, pb := range rec.PubKeys {
		pk, err := unmarshalPubKey(pb)
		if err != nil {
			return nil, fmt.Errorf("invalid public key for peer %d: %w", id, err)
		}
		pubs[id] = pk
	}
	selfPub, ok := pubs[selfID]
	if !ok {
		return nil, fmt.Errorf("missing self public key for replica %d", selfID)
	}
	priv := &ecdsa.PrivateKey{
		PublicKey: *selfPub,
		D:         new(big.Int).SetBytes(rec.PrivD),
	}
	return &KeyStore{
		selfID:  selfID,
		priv:    priv,
		pubKeys: pubs,
	}, nil
}

// NewInMemoryKeyStores creates n independent Bulletin-PKI P-256 ECDSA KeyStores in memory.
func NewInMemoryKeyStores(n int) []*KeyStore {
	curve := elliptic.P256()
	privs := make([]*ecdsa.PrivateKey, n)
	pubs := make(map[int64]*ecdsa.PublicKey, n)
	for i := 0; i < n; i++ {
		sk, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			panic(fmt.Sprintf("ecdsa.GenerateKey failed: %v", err))
		}
		privs[i] = sk
		pubs[int64(i)] = &sk.PublicKey
	}
	stores := make([]*KeyStore, n)
	for i := 0; i < n; i++ {
		peerCopy := make(map[int64]*ecdsa.PublicKey, n)
		for id, pk := range pubs {
			peerCopy[id] = pk
		}
		stores[i] = &KeyStore{
			selfID:  int64(i),
			priv:    privs[i],
			pubKeys: peerCopy,
		}
	}
	return stores
}

// Sign computes an ASN.1 DER P-256 ECDSA signature over SHA-256(msg).
func (ks *KeyStore) Sign(msg []byte) []byte {
	if ks == nil || ks.priv == nil {
		return nil
	}
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, ks.priv, digest[:])
	if err != nil {
		return nil
	}
	return sig
}

// Verify checks signerID's ASN.1 DER P-256 ECDSA signature over SHA-256(msg).
func (ks *KeyStore) Verify(signerID int64, msg []byte, sig []byte) bool {
	if ks == nil || len(sig) == 0 {
		return false
	}
	pub, ok := ks.pubKeys[signerID]
	if !ok || pub == nil {
		return false
	}
	digest := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(pub, digest[:], sig)
}

// ConcatenateQC builds a quorum certificate by concatenating `threshold` individually
// verified ECDSA signatures (matching sDumbo Section VI Footnote 12 & Dumbo-NG Section 7.1).
func (ks *KeyStore) ConcatenateQC(n int, threshold int, verifiedShares map[int64][]byte) (*bls.QC, bool) {
	if ks == nil || n <= 0 || threshold <= 0 || threshold > n || len(verifiedShares) < threshold {
		return nil, false
	}
	ids := make([]int64, 0, len(verifiedShares))
	for id, sig := range verifiedShares {
		if id >= 0 && int(id) < n && len(sig) > 0 && len(sig) <= 0xFFFF {
			ids = append(ids, id)
		}
	}
	if len(ids) < threshold {
		return nil, false
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	ids = ids[:threshold]

	bitmap := bls.NewBitmap(n)
	totalBytes := 0
	for _, id := range ids {
		bls.SetSigner(bitmap, int(id))
		totalBytes += 2 + len(verifiedShares[id])
	}

	concat := make([]byte, 0, totalBytes)
	var lenBuf [2]byte
	for _, id := range ids {
		sig := verifiedShares[id]
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(sig)))
		concat = append(concat, lenBuf[:]...)
		concat = append(concat, sig...)
	}
	return &bls.QC{Bitmap: bitmap, Sig: concat}, true
}

// VerifyConcatenatedQC verifies a concatenated-ECDSA quorum certificate by verifying
// every individual ECDSA signature included in the certificate (no batching or skipping).
func (ks *KeyStore) VerifyConcatenatedQC(n int, msg []byte, threshold int, qc *bls.QC) bool {
	if ks == nil || qc == nil || n <= 0 || len(msg) == 0 || threshold <= 0 || threshold > n || len(qc.Sig) == 0 {
		return false
	}
	cnt, ok := bls.ValidateAndCountBitmap(qc.Bitmap, n)
	if !ok || cnt < threshold {
		return false
	}
	digest := sha256.Sum256(msg)
	off := 0
	verified := 0
	for i := 0; i < n; i++ {
		if !bls.HasSigner(qc.Bitmap, i) {
			continue
		}
		if off+2 > len(qc.Sig) {
			return false
		}
		sigLen := int(binary.BigEndian.Uint16(qc.Sig[off : off+2]))
		off += 2
		if sigLen <= 0 || off+sigLen > len(qc.Sig) {
			return false
		}
		pub, exists := ks.pubKeys[int64(i)]
		if !exists || pub == nil {
			return false
		}
		if !ecdsa.VerifyASN1(pub, digest[:], qc.Sig[off:off+sigLen]) {
			return false
		}
		off += sigLen
		verified++
	}
	return off == len(qc.Sig) && verified >= threshold
}

// FormatAPIDMsg formats a canonical domain-separated payload for APID equivocation-detection signatures.
func FormatAPIDMsg(domain string, sender int64, instanceOrSlot int, digest []byte) []byte {
	const prefix = "RETI-APID-SIG-V1:"
	buf := make([]byte, 0, len(prefix)+len(domain)+1+16+len(digest))
	buf = append(buf, prefix...)
	buf = append(buf, domain...)
	buf = append(buf, ':')
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], uint64(sender))
	binary.BigEndian.PutUint64(hdr[8:16], uint64(instanceOrSlot))
	buf = append(buf, hdr[:]...)
	buf = append(buf, digest...)
	return buf
}
