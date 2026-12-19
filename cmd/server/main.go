package main

import (
	"context"
	"encoding/binary"
	"flag"
	"log"
	"math/rand"
	"os"
	"os/signal"
	"bftlib/src/communication/receiver"
	"bftlib/src/communication/sender"
	"bftlib/src/config"
	"bftlib/src/consensus"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"syscall"
	"time"
)

const helpText = `
Main entrypoint for BFT replica server.
Usage:
  server [flags] <ReplicaID>
`

func raiseFileDescriptorLimit() {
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

// buildDeterministicTxPool pre-builds a ring of incompressible pseudo-random transactions of exact size txSize
// seeded deterministically by nodeID so different protocols tested on the same cluster process identical byte streams.
func buildDeterministicTxPool(nodeID int64, txSize int, poolBatches int, batchSize int) [][][]byte {
	if txSize <= 0 {
		txSize = 250
	}
	if txSize < 16 {
		txSize = 16
	}
	if poolBatches < 4 {
		poolBatches = 4
	}
	if batchSize < 1 {
		batchSize = 1
	}
	rng := rand.New(rand.NewSource(nodeID*1000003 + 0x52455449424654))
	ring := make([][][]byte, poolBatches)
	var seq uint64
	for p := 0; p < poolBatches; p++ {
		batch := make([][]byte, batchSize)
		// Share a deterministic random tail across 64-tx chunks while keeping unique 16B header + incompressible entropy.
		var baseBlock []byte
		for i := 0; i < batchSize; i++ {
			if i%64 == 0 {
				baseBlock = make([]byte, txSize)
				_, _ = rng.Read(baseBlock)
			}
			tx := make([]byte, txSize)
			copy(tx, baseBlock)
			seq++
			binary.BigEndian.PutUint64(tx[0:8], uint64(nodeID))
			binary.BigEndian.PutUint64(tx[8:16], seq)
			batch[i] = tx
		}
		ring[p] = batch
	}
	return ring
}

func runBenchmarkFeeder(
	ctx context.Context,
	nodeID int64,
	cfg *config.Config,
	transport *sender.GRPCTransport,
	replica *consensus.Replica,
	srv *receiver.Server,
	targetEpochs int,
	startUnixMs int64,
	graceMs int,
	maxRunSec int,
) {
	batchSize := cfg.MaxBatchSize
	if batchSize < 1 {
		batchSize = 1
	}
	txSize := cfg.MaxTxSize
	if txSize <= 0 {
		txSize = 250
	}

	// Pre-build distinct incompressible batches before T0 so feeding adds ~0 CPU overhead during measurement.
	poolBatches := 8
	initialSeed := 3
	lowWater := 2 * batchSize
	if batchSize >= 5000 {
		poolBatches = 2
		initialSeed = 2
		lowWater = batchSize
	}
	txRing := buildDeterministicTxPool(nodeID, txSize, poolBatches, batchSize)

	// Pre-warm all n gRPC connections (waiting up to 25s for all peer TCP listeners across 6 continents).
	warmCtx, warmCancel := context.WithTimeout(ctx, 25*time.Second)
	transport.WarmupPeers(warmCtx)
	warmCancel()

	if startUnixMs > 0 {
		waitDur := time.Until(time.UnixMilli(startUnixMs))
		if waitDur > 0 {
			timer := time.NewTimer(waitDur)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
	}

	log.Printf("[BenchStart] replica %d starting load injection at %d ms (batchSize=%d, txSize=%d, targetEpochs=%d)",
		nodeID, time.Now().UnixMilli(), batchSize, txSize, targetEpochs)

	ringIdx := 0
	// Immediately seed full batches into RequestQueue at T0.
	for k := 0; k < initialSeed; k++ {
		replica.FeedBenchmarkBatch(txRing[ringIdx%len(txRing)])
		ringIdx++
	}

	deadline := time.Now().Add(time.Duration(maxRunSec) * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()

	reachedAt := time.Time{}
	graceDur := time.Duration(graceMs) * time.Millisecond

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			for replica.QueueLen() <= lowWater {
				replica.FeedBenchmarkBatch(txRing[ringIdx%len(txRing)])
				ringIdx++
			}
			committed := replica.CommittedEpochs()
			if reachedAt.IsZero() && committed >= targetEpochs {
				reachedAt = now
				log.Printf("[BenchReached] replica %d committed %d/%d epochs, entering %dms grace window",
					nodeID, committed, targetEpochs, graceMs)
			}
			if !reachedAt.IsZero() && now.Sub(reachedAt) >= graceDur {
				log.Printf("[BenchDone] replica %d shutting down cleanly at %d committed epochs", nodeID, committed)
				srv.Stop()
				replica.Stop()
				return
			}
			if maxRunSec > 0 && now.After(deadline) {
				log.Printf("[BenchTimeout] replica %d hit maxRunSec=%ds at %d/%d committed epochs",
					nodeID, maxRunSec, committed, targetEpochs)
				srv.Stop()
				replica.Stop()
				return
			}
		}
	}
}

func main() {
	raiseFileDescriptorLimit()
	helpPtr := flag.Bool("help", false, helpText)
	homePtr := flag.String("home", "", "project root directory containing etc/conf.json")
	cfgPtr := flag.String("config", "", "explicit path to conf.json")
	benchTargetEpochs := flag.Int("bench-target-epochs", 0, "optional benchmark target committed epochs before auto-shutdown")
	benchStartUnixMs := flag.Int64("bench-start-unix-ms", 0, "optional UTC unix timestamp (ms) barrier to release benchmark load")
	benchGraceMs := flag.Int("bench-grace-ms", 4000, "grace window (ms) to keep participating after reaching bench-target-epochs")
	benchMaxSec := flag.Int("bench-max-sec", 300, "hard timeout (seconds) after bench start in benchmark mode")
	flag.Parse()

	args := flag.Args()
	if *helpPtr || len(args) < 1 {
		log.Print(helpText)
		return
	}
	replicaID := args[0]
	nodeID, err := utils.StringToInt64(replicaID)
	if err != nil {
		log.Fatalf("[Server] invalid replica ID %q: %v", replicaID, err)
	}

	cfg, err := config.LoadDefault(*homePtr, *cfgPtr)
	if err != nil {
		log.Fatalf("[Server] failed to load configuration: %v", err)
	}
	if cfg.ListenPort(replicaID) == "" {
		log.Fatalf("[Server] replica ID %q not found in configuration", replicaID)
	}

	logger := logging.NewLogger(replicaID, cfg.HomeDir, cfg.LogOpt)
	defer logger.Close()
	logging.ConfigureDefault(replicaID, cfg.HomeDir, cfg.LogOpt)

	q := quorum.NewParams(cfg.NumReplicas())
	ctype := consensus.ConsensusType(cfg.Consensus)
	needBLS := ctype == consensus.Dumbo || ctype == consensus.SDumbo || ctype == consensus.DumboNG || ctype == consensus.JUMBO
	needRetiPKI := ctype == consensus.SDumbo || ctype == consensus.DumboNG ||
		ctype == consensus.RetiBFT || ctype == consensus.RetiBFTOpt || ctype == consensus.RetiBFTFast || ctype == consensus.Mysticeti
	crypto, err := cryptolib.LoadReplicaCryptoSelective(cfg.HomeDir, nodeID, q.SQuorumSize(), needBLS, needRetiPKI)
	if err != nil {
		log.Fatalf("[Server] failed to load cryptographic keys for replica %s: %v", replicaID, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	transport := sender.NewGRPCTransport(cfg, crypto, logger)
	defer transport.Close()
	replica, err := consensus.NewReplica(ctx, replicaID, cfg, crypto, transport, logger)
	if err != nil {
		log.Fatalf("[Server] failed to initialize replica %s: %v", replicaID, err)
	}
	if *benchTargetEpochs > 0 {
		replica.SetBenchmarkMode(true)
	}

	srv := receiver.NewServer(cfg, replicaID, replica, logger)
	if err := srv.Listen(); err != nil {
		log.Fatalf("[Server] failed to listen on replica %s port: %v", replicaID, err)
	}

	replica.Start()
	defer replica.Stop()

	if *benchTargetEpochs > 0 {
		go runBenchmarkFeeder(
			ctx, nodeID, cfg, transport, replica, srv,
			*benchTargetEpochs, *benchStartUnixMs, *benchGraceMs, *benchMaxSec,
		)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			log.Printf("[Server] shutting down replica %s", replicaID)
			srv.Stop()
			replica.Stop()
		case <-ctx.Done():
		}
	}()

	log.Printf("**Starting replica %s", replicaID)
	if err := srv.Serve(); err != nil {
		log.Fatalf("[Server] gRPC server error: %v", err)
	}
}
