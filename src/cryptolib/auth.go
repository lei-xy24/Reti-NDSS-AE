package cryptolib

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/cryptolib/ecdsa"
	prf "bftlib/src/cryptolib/threshprf"
)

// Crypto encapsulates per-replica pairwise HMAC channel authentication, low/high-threshold PRF, BLS12-381, and Bulletin-PKI ECDSA keys.
type Crypto struct {
	nodeID       int64
	peerMACKeys  map[int64][]byte
	prfStore     *prf.KeyStore
	highPRFStore *prf.KeyStore
	blsStore     *bls.KeyStore
	ecdsaStore   *ecdsa.KeyStore
}

func macKeyDir(homeDir string, id int64) string {
	return filepath.Join(homeDir, "etc", "mac_key", fmt.Sprintf("%d", id))
}

// SaveMACKeyDealer generates independent 256-bit symmetric keys K_{i,j} = K_{j,i}
// and writes only replica i's pairwise keys to <homeDir>/etc/mac_key/<i>/mac.key.
func SaveMACKeyDealer(homeDir string, n int64) error {
	matrix := make([][][]byte, n)
	for i := int64(0); i < n; i++ {
		matrix[i] = make([][]byte, n)
	}
	for i := int64(0); i < n; i++ {
		for j := i; j < n; j++ {
			key := make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				return fmt.Errorf("failed to generate random MAC key: %w", err)
			}
			matrix[i][j] = key
			matrix[j][i] = key
		}
	}
	for i := int64(0); i < n; i++ {
		nodeKeys := make(map[int64][]byte, n)
		for j := int64(0); j < n; j++ {
			nodeKeys[j] = matrix[i][j]
		}
		data, err := json.Marshal(nodeKeys)
		if err != nil {
			return fmt.Errorf("failed to marshal MAC keys: %w", err)
		}
		dir := macKeyDir(homeDir, i)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create dir %s: %w", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "mac.key"), data, 0600); err != nil {
			return fmt.Errorf("failed to write mac.key for %d: %w", i, err)
		}
	}
	return nil
}

// LoadReplicaCrypto loads all available cryptographic key suites for replica nodeID from homeDir.
func LoadReplicaCrypto(homeDir string, nodeID int64, threshold int) (*Crypto, error) {
	return LoadReplicaCryptoSelective(homeDir, nodeID, threshold, true, true)
}

// LoadReplicaCryptoSelective loads pairwise MAC and low-threshold PRF keys, plus optional BLS and HighPRF/ECDSA suites.
func LoadReplicaCryptoSelective(homeDir string, nodeID int64, threshold int, needBLS bool, needRetiPKI bool) (*Crypto, error) {
	macFile := filepath.Join(macKeyDir(homeDir, nodeID), "mac.key")
	raw, err := os.ReadFile(macFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", macFile, err)
	}
	var peerKeys map[int64][]byte
	if err := json.Unmarshal(raw, &peerKeys); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", macFile, err)
	}
	ks, err := prf.LoadKeyStore(homeDir, nodeID, threshold)
	if err != nil {
		return nil, err
	}
	var blsKS *bls.KeyStore
	if needBLS && bls.HasKeyFile(homeDir, nodeID) {
		blsKS, err = bls.LoadKeyStore(homeDir, nodeID)
		if err != nil {
			return nil, err
		}
	}
	var highPRF *prf.KeyStore
	if needRetiPKI && prf.HasKeyDir(homeDir, prf.HighSubDir, nodeID) {
		highPRF, err = prf.LoadKeyStoreDir(homeDir, prf.HighSubDir, nodeID, 0)
		if err != nil {
			return nil, err
		}
	}
	var ecdsaKS *ecdsa.KeyStore
	if needRetiPKI && ecdsa.HasKeyFile(homeDir, nodeID) {
		ecdsaKS, err = ecdsa.LoadKeyStore(homeDir, nodeID)
		if err != nil {
			return nil, err
		}
	}
	return &Crypto{
		nodeID:       nodeID,
		peerMACKeys:  peerKeys,
		prfStore:     ks,
		highPRFStore: highPRF,
		blsStore:     blsKS,
		ecdsaStore:   ecdsaKS,
	}, nil
}

// NewInMemoryCryptoSuite builds a complete set of n replica Crypto instances in memory for testing.
func NewInMemoryCryptoSuite(n int, threshold int) []*Crypto {
	matrix := make([][][]byte, n)
	for i := 0; i < n; i++ {
		matrix[i] = make([][]byte, n)
	}
	for i := 0; i < n; i++ {
		for j := i; j < n; j++ {
			key := make([]byte, 32)
			_, _ = rand.Read(key)
			matrix[i][j] = key
			matrix[j][i] = key
		}
	}
	prfStores := prf.NewInMemoryKeyStores(n, threshold)
	coinThresh := n - (n-1)/3
	if coinThresh < 1 {
		coinThresh = 1
	}
	if coinThresh > n {
		coinThresh = n
	}
	blsStores := bls.NewInMemoryKeyStores(n, coinThresh)
	highPRFStores := prf.NewInMemoryKeyStores(n, coinThresh)
	ecdsaStores := ecdsa.NewInMemoryKeyStores(n)
	suite := make([]*Crypto, n)
	for i := 0; i < n; i++ {
		peerKeys := make(map[int64][]byte, n)
		for j := 0; j < n; j++ {
			peerKeys[int64(j)] = matrix[i][j]
		}
		suite[i] = &Crypto{
			nodeID:       int64(i),
			peerMACKeys:  peerKeys,
			prfStore:     prfStores[i],
			highPRFStore: highPRFStores[i],
			blsStore:     blsStores[i],
			ecdsaStore:   ecdsaStores[i],
		}
	}
	return suite
}

func (c *Crypto) BLS() *bls.KeyStore {
	if c == nil {
		return nil
	}
	return c.blsStore
}

func (c *Crypto) ECDSA() *ecdsa.KeyStore {
	if c == nil {
		return nil
	}
	return c.ecdsaStore
}

func (c *Crypto) HighPRF() *prf.KeyStore {
	if c == nil {
		return nil
	}
	return c.highPRFStore
}

func (c *Crypto) NodeID() int64 {
	return c.nodeID
}

func computeDirectionalMAC(key []byte, src int64, dest int64, msg []byte) []byte {
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], uint64(src))
	binary.BigEndian.PutUint64(hdr[8:16], uint64(dest))
	mac := hmac.New(sha256.New, key)
	mac.Write(hdr[:])
	mac.Write(msg)
	return mac.Sum(nil)
}

func (c *Crypto) GenMAC(dest int64, msg []byte) ([]byte, error) {
	if c == nil || c.peerMACKeys == nil {
		return nil, fmt.Errorf("MAC keys not initialized")
	}
	key, ok := c.peerMACKeys[dest]
	if !ok || len(key) == 0 {
		return nil, fmt.Errorf("missing pairwise MAC key for (%d -> %d)", c.nodeID, dest)
	}
	return computeDirectionalMAC(key, c.nodeID, dest, msg), nil
}

func (c *Crypto) VerifyMAC(src int64, msg []byte, sig []byte) bool {
	if c == nil || len(sig) == 0 || c.peerMACKeys == nil {
		return false
	}
	key, ok := c.peerMACKeys[src]
	if !ok || len(key) == 0 {
		return false
	}
	expected := computeDirectionalMAC(key, src, c.nodeID, msg)
	return hmac.Equal(expected, sig)
}

func (c *Crypto) GenPRFShare(input []byte) []byte {
	if c == nil || c.prfStore == nil {
		return nil
	}
	return c.prfStore.ComputeShare(input)
}

func (c *Crypto) VerifyPRFShare(C []byte, nodeID int64, share []byte) bool {
	if c == nil || c.prfStore == nil {
		return false
	}
	return c.prfStore.VerifyShareNode(C, nodeID, share)
}

func (c *Crypto) CombinePRFShares(idarr []int64, shares [][]byte) []byte {
	if c == nil || c.prfStore == nil {
		return nil
	}
	return c.prfStore.Combine(idarr, shares)
}
