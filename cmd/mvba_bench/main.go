package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/broadcast/apdb"
	"bftlib/src/broadcast/wrbc"
	"bftlib/src/communication/receiver"
	"bftlib/src/communication/sender"
	"bftlib/src/config"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/mvba/constmvba"
	"bftlib/src/mvba/dumbomvba"
	"bftlib/src/mvba/retimvba"
	"bftlib/src/mvba/smvba"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"syscall"
	"time"

	"github.com/vmihailenco/msgpack"
)

func raiseFDLimit() {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return
	}
	const target uint64 = 65535
	if lim.Cur >= target {
		return
	}
	desired := target
	if lim.Max > 0 && lim.Max < desired {
		desired = lim.Max
	}
	if desired > lim.Cur {
		lim.Cur = desired
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim)
	}
}

type mvbaBenchNode struct {
	proto    string
	n        int
	q        quorum.Params
	lowCoin  *coin.Engine
	highCoin *coin.Engine
	aba      *pisa.Engine
	wrbc     *wrbc.Engine
	apdb     *apdb.Engine

	retiEngine  *retimvba.Engine
	constEngine *constmvba.Engine
	smvbaEngine *smvba.Engine
	dumboEngine *dumbomvba.Engine
}

func (h *mvbaBenchNode) HandleClientRequest(bool, []byte) {}

func (h *mvbaBenchNode) HandleRBCMsg(raw []byte) {
	switch h.proto {
	case "fin-mvba":
		if h.wrbc != nil {
			h.wrbc.HandleMsg(raw)
		}
	case "dumbo-mvba":
		if h.apdb != nil {
			h.apdb.HandleMsg(raw)
		}
	}
}

func (h *mvbaBenchNode) HandleECRBCMsg([]byte) {}

func (h *mvbaBenchNode) HandleMVBAMsg(raw []byte) {
	switch h.proto {
	case "reti-mvba":
		if h.retiEngine != nil {
			h.retiEngine.HandleMsg(raw)
		}
	case "fin-mvba":
		if h.constEngine != nil {
			h.constEngine.HandleDistributeMsg(raw)
		}
	case "smvba", "dumbo-mvba":
		if h.smvbaEngine != nil {
			h.smvbaEngine.HandleMsg(raw)
		}
	}
}

func (h *mvbaBenchNode) HandleABAMsg(raw []byte) {
	if h.aba != nil {
		h.aba.HandleABAMsg(raw)
	}
}

func (h *mvbaBenchNode) HandlePRFMsg(raw []byte) {
	if h.lowCoin != nil {
		h.lowCoin.HandleCoinMsg(raw)
	}
	if h.highCoin != nil {
		h.highCoin.HandleCoinMsg(raw)
	}
}

type mvbaResultSummary struct {
	Protocol      string    `json:"protocol"`
	ReplicaID     int64     `json:"replica_id"`
	N             int       `json:"n"`
	F             int       `json:"f"`
	WarmupEpochs  int       `json:"warmup_epochs"`
	MeasureEpochs int       `json:"measure_epochs"`
	AvgLatencyMs  float64   `json:"avg_latency_ms"`
	LatenciesMs   []float64 `json:"latencies_ms"`
}

func makeProposalVector(n int, f int, nodeID int64, ep int) []int {
	vec := make([]int, n)
	for i := 0; i < n; i++ {
		vec[i] = 1
	}
	if f >= 1 && n > 1 {
		// Each replica proposes a distinct valid (n-1)-identifier subset (>= n - f).
		vec[(int(nodeID)+ep)%n] = 0
	}
	return vec
}

func validateVectorBytes(n int, quorumSize int, raw []byte) bool {
	var vec []int
	if err := msgpack.Unmarshal(raw, &vec); err != nil || len(vec) != n {
		return false
	}
	ones := 0
	for i := 0; i < n; i++ {
		if vec[i] == 1 {
			ones++
		} else if vec[i] != 0 {
			return false
		}
	}
	return ones >= quorumSize
}

func main() {
	raiseFDLimit()
	homePtr := flag.String("home", "", "project root directory containing etc/conf.json")
	cfgPtr := flag.String("config", "", "explicit path to conf.json")
	protoPtr := flag.String("proto", "reti-mvba", "MVBA protocol: reti-mvba | fin-mvba | smvba | dumbo-mvba")
	warmupPtr := flag.Int("warmup", 3, "warmup epochs excluded from latency average")
	epochsPtr := flag.Int("epochs", 20, "measured MVBA epochs")
	startUnixMs := flag.Int64("start-unix-ms", 0, "UTC unix timestamp (ms) barrier to start epoch 1")
	graceMs := flag.Int("grace-ms", 2000, "grace window (ms) to keep serving peers after finishing final epoch")
	maxSec := flag.Int("max-sec", 180, "hard timeout in seconds")
	outPtr := flag.String("out", "", "optional JSON result path")
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 {
		log.Fatalf("Usage: mvba_bench [flags] <ReplicaID>")
	}
	replicaID := args[0]
	nodeID, err := utils.StringToInt64(replicaID)
	if err != nil {
		log.Fatalf("[MVBABench] invalid replica ID %q: %v", replicaID, err)
	}

	cfg, err := config.LoadDefault(*homePtr, *cfgPtr)
	if err != nil {
		log.Fatalf("[MVBABench] failed to load config: %v", err)
	}
	if cfg.ListenPort(replicaID) == "" {
		log.Fatalf("[MVBABench] replica ID %q not found in config", replicaID)
	}

	n := cfg.NumReplicas()
	q := quorum.NewParams(n)
	proto := *protoPtr

	var needBLS, needRetiPKI bool
	switch proto {
	case "reti-mvba":
		needBLS, needRetiPKI = false, true
	case "fin-mvba":
		needBLS, needRetiPKI = false, false
	case "smvba":
		needBLS, needRetiPKI = true, true
	case "dumbo-mvba":
		needBLS, needRetiPKI = true, false
	default:
		log.Fatalf("[MVBABench] unsupported -proto=%q (expected reti-mvba, fin-mvba, smvba, or dumbo-mvba)", proto)
	}

	logger := logging.NewLogger(replicaID, cfg.HomeDir, cfg.LogOpt)
	defer logger.Close()

	crypto, err := cryptolib.LoadReplicaCryptoSelective(cfg.HomeDir, nodeID, q.SQuorumSize(), needBLS, needRetiPKI)
	if err != nil {
		log.Fatalf("[MVBABench] failed to load keys for replica %s (%s): %v", replicaID, proto, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*maxSec)*time.Second)
	defer cancel()

	transport := sender.NewGRPCTransport(cfg, crypto, logger)
	defer transport.Close()

	node := &mvbaBenchNode{
		proto: proto,
		n:     n,
		q:     q,
	}

	totalEpochs := *warmupPtr + *epochsPtr
	allOnes := make([]int, n)
	for i := 0; i < n; i++ {
		allOnes[i] = 1
	}

	switch proto {
	case "reti-mvba":
		node.lowCoin = coin.NewEngine(nodeID, n, q, crypto, transport, logger, false)
		node.highCoin = coin.NewHighThresholdEngine(nodeID, n, q, crypto.HighPRF(), transport, logger, false)
		node.aba = pisa.NewEngine(ctx, nodeID, n, cfg, q, crypto, transport, node.lowCoin, logger, false)
		node.retiEngine = retimvba.NewEngine(ctx, nodeID, n, q, crypto, transport, node.highCoin, node.aba, logger, false)

	case "fin-mvba":
		node.lowCoin = coin.NewEngine(nodeID, n, q, crypto, transport, logger, false)
		node.aba = pisa.NewEngine(ctx, nodeID, n, cfg, q, crypto, transport, node.lowCoin, logger, true)
		node.wrbc = wrbc.NewEngine(nodeID, n, crypto, transport, logger, false)
		node.constEngine = constmvba.NewEngine(ctx, nodeID, n, nil, q, crypto, transport, node.wrbc, node.lowCoin, node.aba, logger, false, cfg.SleepTimer)
		for ep := 1; ep <= totalEpochs; ep++ {
			node.wrbc.UpdateDelivered(ep, allOnes)
		}

	case "smvba":
		node.smvbaEngine = smvba.NewEngineWithMode(ctx, nodeID, n, smvba.QCModeECDSA, crypto, transport, logger)

	case "dumbo-mvba":
		node.apdb = apdb.NewEngine(nodeID, n, crypto, transport, logger)
		node.smvbaEngine = smvba.NewEngineWithMode(ctx, nodeID, n, smvba.QCModeKOSKBLS, crypto, transport, logger)
		node.dumboEngine = dumbomvba.NewEngine(n, node.apdb, node.smvbaEngine)
	}

	srv := receiver.NewServer(cfg, replicaID, node, logger)
	if err := srv.Listen(); err != nil {
		log.Fatalf("[MVBABench] failed to listen on replica %s: %v", replicaID, err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			cancel()
			srv.Stop()
		case <-ctx.Done():
			srv.Stop()
		}
	}()

	go func() {
		warmCtx, warmCancel := context.WithTimeout(ctx, 20*time.Second)
		transport.WarmupPeers(warmCtx)
		warmCancel()

		if *startUnixMs > 0 {
			if waitDur := time.Until(time.UnixMilli(*startUnixMs)); waitDur > 0 {
				t := time.NewTimer(waitDur)
				select {
				case <-t.C:
				case <-ctx.Done():
					t.Stop()
					return
				}
			}
		}

		pred := func(raw []byte) bool {
			return validateVectorBytes(n, q.QuorumSize(), raw)
		}

		const keepHistory = 5
		latencies := make([]float64, 0, *epochsPtr)
		var sumMs float64

		for ep := 1; ep <= totalEpochs; ep++ {
			vec := makeProposalVector(n, q.FSize(), nodeID, ep)
			rawVec, err := msgpack.Marshal(vec)
			if err != nil {
				log.Fatalf("[MVBABench] failed to marshal vector: %v", err)
			}

			t0 := time.Now()
			switch proto {
			case "reti-mvba":
				_, err = node.retiEngine.ProposeAndWait(ctx, ep, rawVec, pred)
				if ep > keepHistory {
					node.retiEngine.ClearEpoch(ep - keepHistory)
				}
			case "fin-mvba":
				node.constEngine.InitForEpoch(ep, nil, 0)
				node.constEngine.StartMVBA(int(nodeID)+n*ep, ep, vec)
				_, err = node.constEngine.WaitDecide(ctx, ep)
				if ep > keepHistory {
					node.constEngine.ClearEpoch(ep - keepHistory)
				}
			case "smvba":
				_, err = node.smvbaEngine.ProposeAndWait(ctx, ep, rawVec, pred)
				if ep > keepHistory {
					node.smvbaEngine.ClearInstancesBefore(ep - keepHistory)
				}
			case "dumbo-mvba":
				_, err = node.dumboEngine.ProposeAndWait(ctx, ep, rawVec, pred)
				if ep > keepHistory {
					node.dumboEngine.ClearEpoch(ep - keepHistory)
				}
			}
			if err != nil {
				log.Fatalf("[MVBABench] replica %d failed at epoch %d (%s): %v", nodeID, ep, proto, err)
			}
			durMs := float64(time.Since(t0).Microseconds()) / 1000.0
			if ep > *warmupPtr {
				latencies = append(latencies, durMs)
				sumMs += durMs
			}
		}

		avgMs := 0.0
		if len(latencies) > 0 {
			avgMs = sumMs / float64(len(latencies))
		}

		outPath := *outPtr
		if outPath == "" {
			outPath = filepath.Join(cfg.HomeDir, "var", "log", replicaID, fmt.Sprintf("mvba_%s.json", proto))
		}
		_ = os.MkdirAll(filepath.Dir(outPath), 0o755)
		summary := mvbaResultSummary{
			Protocol:      proto,
			ReplicaID:     nodeID,
			N:             n,
			F:             q.FSize(),
			WarmupEpochs:  *warmupPtr,
			MeasureEpochs: *epochsPtr,
			AvgLatencyMs:  avgMs,
			LatenciesMs:   latencies,
		}
		if data, err := json.MarshalIndent(summary, "", "  "); err == nil {
			_ = os.WriteFile(outPath, data, 0o644)
		}

		if *graceMs > 0 {
			time.Sleep(time.Duration(*graceMs) * time.Millisecond)
		}
		srv.Stop()
	}()

	if err := srv.Serve(); err != nil {
		log.Fatalf("[MVBABench] serve error: %v", err)
	}
}
