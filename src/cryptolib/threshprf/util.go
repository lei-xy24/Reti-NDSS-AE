package threshprf

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	DefaultSubDir = "thresprf_key"
	HighSubDir    = "thresprf_high_key"
)

// KeyStore manages one replica's threshold PRF secret share and cached verification keys of all peers.
type KeyStore struct {
	mu        sync.RWMutex
	homeDir   string
	subDir    string
	selfID    int64
	threshold int64
	sk        []byte
	vkX       []byte
	vkY       []byte
	peerVKs   map[int64][2][]byte
}

func keyDirIn(homeDir string, subDir string, id int64) string {
	if subDir == "" {
		subDir = DefaultSubDir
	}
	return filepath.Join(homeDir, "etc", subDir, fmt.Sprintf("%d", id))
}

func keyDir(homeDir string, id int64) string {
	return keyDirIn(homeDir, DefaultSubDir, id)
}

// HasKeyDir reports whether a threshold PRF key directory exists for selfID under etc/<subDir>/<selfID>.
func HasKeyDir(homeDir string, subDir string, selfID int64) bool {
	if homeDir == "" {
		return false
	}
	dir := keyDirIn(homeDir, subDir, selfID)
	st, err := os.Stat(filepath.Join(dir, "sec.key"))
	return err == nil && !st.IsDir()
}

// SaveDealerKeys generates and writes threshold PRF keys for n replicas with threshold k under etc/thresprf_key.
func SaveDealerKeys(homeDir string, n int64, k int64) error {
	return SaveDealerKeysDir(homeDir, DefaultSubDir, n, k)
}

// SaveDealerKeysDir generates and writes threshold PRF keys for n replicas with threshold k under etc/<subDir>.
func SaveDealerKeysDir(homeDir string, subDir string, n int64, k int64) error {
	vks, sks := GenKeyShares(n, k)
	for id := int64(0); id < n; id++ {
		dir := keyDirIn(homeDir, subDir, id)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create PRF key dir %s: %w", dir, err)
		}
		vkb := make([]byte, 64)
		copy(vkb[0:32], vks[id][0])
		copy(vkb[32:64], vks[id][1])
		if err := os.WriteFile(filepath.Join(dir, "ver.key"), vkb, 0644); err != nil {
			return fmt.Errorf("failed to write ver.key for %d: %w", id, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "sec.key"), sks[id], 0600); err != nil {
			return fmt.Errorf("failed to write sec.key for %d: %w", id, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "threshold.key"), []byte(strconv.FormatInt(k, 10)), 0644); err != nil {
			return fmt.Errorf("failed to write threshold.key for %d: %w", id, err)
		}
	}
	return nil
}

// LoadKeyStore loads replica selfID's secret and verification key from etc/thresprf_key.
func LoadKeyStore(homeDir string, selfID int64, threshold int) (*KeyStore, error) {
	return LoadKeyStoreDir(homeDir, DefaultSubDir, selfID, threshold)
}

// LoadKeyStoreDir loads replica selfID's secret and verification key from etc/<subDir>.
// If threshold <= 0, it reads threshold.key from the key directory.
func LoadKeyStoreDir(homeDir string, subDir string, selfID int64, threshold int) (*KeyStore, error) {
	dir := keyDirIn(homeDir, subDir, selfID)
	if threshold <= 0 {
		tb, err := os.ReadFile(filepath.Join(dir, "threshold.key"))
		if err != nil {
			return nil, fmt.Errorf("failed to read threshold.key in %s: %w", dir, err)
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(string(tb)))
		if err != nil || parsed <= 0 {
			return nil, fmt.Errorf("invalid threshold in %s/threshold.key: %w", dir, err)
		}
		threshold = parsed
	}
	sk, err := os.ReadFile(filepath.Join(dir, "sec.key"))
	if err != nil || len(sk) != 32 {
		return nil, fmt.Errorf("failed to load sec.key for node %d: %w", selfID, err)
	}
	vkb, err := os.ReadFile(filepath.Join(dir, "ver.key"))
	if err != nil || len(vkb) < 64 {
		return nil, fmt.Errorf("failed to load ver.key for node %d: %w", selfID, err)
	}
	vkX := make([]byte, 32)
	vkY := make([]byte, 32)
	copy(vkX, vkb[0:32])
	copy(vkY, vkb[32:64])

	ks := &KeyStore{
		homeDir:   homeDir,
		subDir:    subDir,
		selfID:    selfID,
		threshold: int64(threshold),
		sk:        sk,
		vkX:       vkX,
		vkY:       vkY,
		peerVKs:   make(map[int64][2][]byte),
	}
	ks.peerVKs[selfID] = [2][]byte{vkX, vkY}
	return ks, nil
}

// NewInMemoryKeyStores generates a full set of threshold PRF KeyStores in memory for n replicas.
func NewInMemoryKeyStores(n int, k int) []*KeyStore {
	vks, sks := GenKeyShares(int64(n), int64(k))
	peerMap := make(map[int64][2][]byte, n)
	for i := 0; i < n; i++ {
		peerMap[int64(i)] = vks[i]
	}
	stores := make([]*KeyStore, n)
	for i := 0; i < n; i++ {
		copiedPeers := make(map[int64][2][]byte, n)
		for id, vk := range peerMap {
			copiedPeers[id] = vk
		}
		stores[i] = &KeyStore{
			selfID:    int64(i),
			threshold: int64(k),
			sk:        sks[i],
			vkX:       vks[i][0],
			vkY:       vks[i][1],
			peerVKs:   copiedPeers,
		}
	}
	return stores
}

func (ks *KeyStore) getPeerVK(nodeID int64) ([]byte, []byte, bool) {
	ks.mu.RLock()
	vk, ok := ks.peerVKs[nodeID]
	ks.mu.RUnlock()
	if ok {
		return vk[0], vk[1], true
	}
	if ks.homeDir == "" {
		return nil, nil, false
	}
	vkb, err := os.ReadFile(filepath.Join(keyDirIn(ks.homeDir, ks.subDir, nodeID), "ver.key"))
	if err != nil || len(vkb) < 64 {
		return nil, nil, false
	}
	vx := make([]byte, 32)
	vy := make([]byte, 32)
	copy(vx, vkb[0:32])
	copy(vy, vkb[32:64])

	ks.mu.Lock()
	ks.peerVKs[nodeID] = [2][]byte{vx, vy}
	ks.mu.Unlock()
	return vx, vy, true
}

func (ks *KeyStore) ComputeShare(C []byte) []byte {
	return ComputeShare(C, ks.sk, ks.vkX, ks.vkY)
}

func (ks *KeyStore) VerifyShareNode(C []byte, nodeID int64, share []byte) bool {
	vx, vy, ok := ks.getPeerVK(nodeID)
	if !ok {
		return false
	}
	return VerifyShare(C, vx, vy, share)
}

func (ks *KeyStore) Combine(idarr []int64, shares [][]byte) []byte {
	return CombineShares(idarr, ks.threshold, shares)
}

func (ks *KeyStore) Threshold() int {
	if ks == nil {
		return 0
	}
	return int(ks.threshold)
}
