package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"bftlib/src/utils"
	"strings"
	"sync"
)

type Replica struct {
	ID   string `json:"id"`
	Host string `json:"host"`
	Port string `json:"port"`
}

type Config struct {
	MaxBatchSize   int       `json:"maxBatchSize"`
	MaxTxSize      int       `json:"maxTxSize"`
	SleepTimer     int       `json:"sleepTimer"`
	ClientTimer    int       `json:"clientTimer"`
	BroadcastTimer int       `json:"broadcastTimer"`
	Verbose        bool      `json:"verbose"`
	CryptoOpt      int       `json:"cryptoOpt"`
	LogOpt         int       `json:"logOpt"`
	MaliciousNode  bool      `json:"maliciousNode"`
	MaliciousMode  int       `json:"maliciousMode"`
	MaliciousNID   string    `json:"maliciousNID"`
	SplitPorts      bool      `json:"splitPorts"`
	Consensus       int       `json:"consensus"`
	NGPipelineDepth int       `json:"ngPipelineDepth"`
	RetiLEStep      int       `json:"retiLEStep,omitempty"`
	FairnessBeta    float64   `json:"fairnessBeta"`
	Replicas        []Replica `json:"replicas"`

	HomeDir      string            `json:"-"`
	NodeIDs      []string          `json:"-"`
	Members      []int             `json:"-"`
	Nodes        map[string]string `json:"-"`
	NodesReverse map[string]string `json:"-"`
	PortMap      map[string]string `json:"-"`
	MaliciousSet map[int64]bool    `json:"-"`
}

var (
	defaultMu  sync.RWMutex
	defaultCfg *Config
)

// ResolveHomeDir locates the project root directory (containing etc/conf.json).
func ResolveHomeDir(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Clean(explicit), nil
	}
	if wd, err := os.Getwd(); err == nil {
		if _, err := os.Stat(filepath.Join(wd, "etc", "conf.json")); err == nil {
			return wd, nil
		}
	}
	exepath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to resolve executable path: %w", err)
	}
	candidate := filepath.Dir(filepath.Dir(exepath))
	return candidate, nil
}

// LoadFromFile loads and validates configuration from an explicit conf.json path.
func LoadFromFile(configPath string, homeDir string) (*Config, error) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %s: %w", configPath, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file %s: %w", configPath, err)
	}
	if homeDir == "" {
		homeDir = filepath.Dir(filepath.Dir(configPath))
	}
	cfg.HomeDir = homeDir
	if err := cfg.InitializeDerived(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// InitializeDerived populates derived lookup tables from cfg.Replicas and cfg.MaliciousNID.
func (c *Config) InitializeDerived() error {
	if len(c.Replicas) == 0 {
		return fmt.Errorf("configuration contains zero replicas")
	}
	if c.MaxBatchSize <= 0 {
		c.MaxBatchSize = 1
	}
	if c.BroadcastTimer <= 0 {
		c.BroadcastTimer = 5000
	}
	if c.ClientTimer <= 0 {
		c.ClientTimer = 5000
	}
	if c.NGPipelineDepth <= 0 {
		c.NGPipelineDepth = 1
	}
	if c.RetiLEStep <= 0 {
		c.RetiLEStep = 1
	}
	if c.FairnessBeta < 0 || c.FairnessBeta >= 1 {
		c.FairnessBeta = 0
	}

	c.Nodes = make(map[string]string, len(c.Replicas))
	c.NodesReverse = make(map[string]string, len(c.Replicas))
	c.PortMap = make(map[string]string, len(c.Replicas))
	c.NodeIDs = make([]string, 0, len(c.Replicas))
	c.Members = make([]int, 0, len(c.Replicas))
	c.MaliciousSet = make(map[int64]bool)

	for _, rep := range c.Replicas {
		nid, err := utils.StringToInt(rep.ID)
		if err != nil {
			return fmt.Errorf("invalid replica id %q: %w", rep.ID, err)
		}
		addr := net.JoinHostPort(rep.Host, rep.Port)
		c.NodeIDs = append(c.NodeIDs, rep.ID)
		c.Members = append(c.Members, nid)
		c.Nodes[rep.ID] = addr
		c.NodesReverse[addr] = rep.ID
		if rep.Host == "127.0.0.1" {
			c.PortMap[rep.ID] = net.JoinHostPort("127.0.0.1", rep.Port)
		} else {
			c.PortMap[rep.ID] = ":" + rep.Port
		}
	}

	trimmed := strings.TrimSpace(c.MaliciousNID)
	if trimmed != "" {
		for _, part := range strings.Split(trimmed, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			mid, err := utils.StringToInt64(part)
			if err != nil {
				return fmt.Errorf("invalid maliciousNID entry %q: %w", part, err)
			}
			c.MaliciousSet[mid] = true
		}
	}
	return nil
}

func (c *Config) NumReplicas() int {
	return len(c.Replicas)
}

func (c *Config) Address(id string) string {
	return c.Nodes[id]
}

func (c *Config) ClientAddress(id string) string {
	addr := c.Nodes[id]
	if !c.SplitPorts || addr == "" {
		return addr
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	p, err := utils.StringToInt(portStr)
	if err != nil {
		return addr
	}
	return net.JoinHostPort(host, utils.IntToString(p+1000))
}

func (c *Config) ListenPort(id string) string {
	return c.PortMap[id]
}

func (c *Config) SplitListenPort(id string) string {
	portStr := strings.TrimPrefix(c.PortMap[id], ":")
	p, err := utils.StringToInt(portStr)
	if err != nil {
		return ""
	}
	return ":" + utils.IntToString(p+1000)
}

func (c *Config) ReplicaIDByAddr(addr string) string {
	return c.NodesReverse[addr]
}

// IsMalicious checks whether nodeID is configured as a simulated Byzantine replica.
// When an explicit MaliciousSet is configured, it takes precedence; otherwise modes 2 and 3 default to 0..(f-1).
func (c *Config) IsMalicious(nodeID int64, fSize int) bool {
	if !c.MaliciousNode {
		return false
	}
	if len(c.MaliciousSet) > 0 {
		return c.MaliciousSet[nodeID]
	}
	if c.MaliciousMode == 2 || c.MaliciousMode == 3 {
		if int(nodeID) < fSize {
			return true
		}
	}
	return false
}

// LoadDefault loads configuration once from homeDir (or auto-resolved homeDir) and caches it.
func LoadDefault(explicitHome string, explicitConfig string) (*Config, error) {
	defaultMu.Lock()
	defer defaultMu.Unlock()

	homeDir, err := ResolveHomeDir(explicitHome)
	if err != nil && explicitConfig == "" {
		return nil, err
	}
	cfgPath := explicitConfig
	if cfgPath == "" {
		cfgPath = filepath.Join(homeDir, "etc", "conf.json")
	}
	cfg, err := LoadFromFile(cfgPath, homeDir)
	if err != nil {
		return nil, err
	}
	defaultCfg = cfg
	return cfg, nil
}

func Current() *Config {
	defaultMu.RLock()
	cfg := defaultCfg
	defaultMu.RUnlock()
	if cfg != nil {
		return cfg
	}
	loaded, err := LoadDefault("", "")
	if err != nil {
		panic(err)
	}
	return loaded
}
