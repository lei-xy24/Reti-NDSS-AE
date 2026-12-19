package consensus

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/config"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"reflect"
	"testing"
	"time"
)

func buildTestConfig(n int, consensusType ConsensusType, maxBatch int, maliciousMode int) *config.Config {
	reps := make([]config.Replica, n)
	for i := 0; i < n; i++ {
		idStr := utils.IntToString(i)
		reps[i] = config.Replica{
			ID:   idStr,
			Host: "127.0.0.1",
			Port: utils.IntToString(11000 + i),
		}
	}
	cfg := &config.Config{
		MaxBatchSize:   maxBatch,
		SleepTimer:     10,
		ClientTimer:    5000,
		BroadcastTimer: 5000,
		Verbose:        false,
		Consensus:      int(consensusType),
		MaliciousNode:  maliciousMode > 0,
		MaliciousMode:  maliciousMode,
		Replicas:       reps,
	}
	if err := cfg.InitializeDerived(); err != nil {
		panic(err)
	}
	return cfg
}

func startInMemoryCluster(t *testing.T, ctx context.Context, cfg *config.Config) (*communication.InMemoryNetwork, []*Replica) {
	t.Helper()
	n := cfg.NumReplicas()
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	replicas := make([]*Replica, n)
	for i := 0; i < n; i++ {
		idStr := utils.IntToString(i)
		tr := net.TransportFor(int64(i), suite[i])
		rep, err := NewReplica(ctx, idStr, cfg, suite[i], tr, logging.NewDiscardLogger())
		if err != nil {
			t.Fatalf("NewReplica(%d) failed: %v", i, err)
		}
		replicas[i] = rep
		net.Register(int64(i), suite[i], rep)
	}
	for _, rep := range replicas {
		rep.Start()
	}
	t.Cleanup(func() {
		for _, rep := range replicas {
			rep.Stop()
		}
	})
	return net, replicas
}

func verifyAgreement(t *testing.T, ctx context.Context, replicas []*Replica, liveIndices []int, ep int, minOutput int) *EpochOutcome {
	t.Helper()
	var ref *EpochOutcome
	refNode := -1
	for _, idx := range liveIndices {
		out, err := replicas[idx].WaitEpoch(ctx, ep)
		if err != nil {
			t.Fatalf("epoch %d replica %d failed to finish: %v", ep, idx, err)
		}
		if out.OutputSize < minOutput {
			t.Fatalf("epoch %d replica %d OutputSize=%d < expected min %d", ep, idx, out.OutputSize, minOutput)
		}
		if len(out.Payloads) != out.OutputSize {
			t.Fatalf("epoch %d replica %d Payloads len %d != OutputSize %d", ep, idx, len(out.Payloads), out.OutputSize)
		}
		if ref == nil {
			ref = out
			refNode = idx
			continue
		}
		if !reflect.DeepEqual(out.DecidedVector, ref.DecidedVector) {
			t.Fatalf("epoch %d DecidedVector mismatch: replica %d=%v vs replica %d=%v",
				ep, refNode, ref.DecidedVector, idx, out.DecidedVector)
		}
		for p := range ref.Payloads {
			if !bytes.Equal(out.Payloads[p], ref.Payloads[p]) {
				t.Fatalf("epoch %d payload #%d mismatch between replica %d and replica %d", ep, p, refNode, idx)
			}
		}
	}
	return ref
}

func TestFINMultiEpochAgreementAndGC(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const n = 4
	const totalEpochs = 10
	const batchPerEpoch = 3
	cfg := buildTestConfig(n, ProtoConst, batchPerEpoch, 0)
	_, replicas := startInMemoryCluster(t, ctx, cfg)

	// Push 10 epochs worth of batches concurrently across all 4 replicas to verify both
	// multi-epoch sequencing and local batchSize isolation (Audit §1.3).
	for ep := 1; ep <= totalEpochs; ep++ {
		for i := 0; i < n; i++ {
			batch := make([][]byte, batchPerEpoch)
			for b := 0; b < batchPerEpoch; b++ {
				batch[b] = []byte(fmt.Sprintf("fin-ep%d-node%d-tx%d-\x00", ep, i, b))
			}
			rawBatch, err := message.SerializeBatch(batch)
			if err != nil {
				t.Fatal(err)
			}
			replicas[i].HandleClientRequest(true, rawBatch)
		}
	}

	live := []int{0, 1, 2, 3}
	for ep := 1; ep <= totalEpochs; ep++ {
		out := verifyAgreement(t, ctx, replicas, live, ep, 3)
		if len(out.Requests) != out.OutputSize*batchPerEpoch {
			t.Fatalf("epoch %d unpacked request count %d != %d", ep, len(out.Requests), out.OutputSize*batchPerEpoch)
		}
	}

	// Once epoch 10 finishes, epochs <= 10 - KeepHistoryEpochs - 1 (i.e. <= 4) are guaranteed pruned on every replica.
	for _, rep := range replicas {
		for oldEp := 1; oldEp <= totalEpochs-KeepHistoryEpochs-1; oldEp++ {
			if rep.HasEpochState(oldEp) {
				t.Fatalf("replica %d leaked historical state for pruned epoch %d", rep.id, oldEp)
			}
		}
	}
}

func TestFINCrashFaultTolerance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cfg := buildTestConfig(4, ProtoConst, 2, 0)
	net, replicas := startInMemoryCluster(t, ctx, cfg)
	net.SetOffline(3, true) // Crash replica 3 (f = 1)

	live := []int{0, 1, 2}
	for ep := 1; ep <= 4; ep++ {
		for _, idx := range live {
			replicas[idx].HandleClientRequest(false, []byte(fmt.Sprintf("crash-test-ep%d-node%d", ep, idx)))
		}
		verifyAgreement(t, ctx, replicas, live, ep, 3)
	}
}

func TestFINByzantineVoterAndDroppedSendRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Node 0 flips all ABA votes (MaliciousMode = 3).
	cfg := buildTestConfig(4, ProtoConst, 1, 3)
	net, replicas := startInMemoryCluster(t, ctx, cfg)

	// Simultaneously drop RBC_SEND (both ECRBC shards and WRBC vectors!) from sender 2 to replica 1,
	// forcing replica 1 to reconstruct ECRBC via ECHO/READY shards AND recover WRBC_2's vector via MVBA_DISTRIBUTE.
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, innerMsg []byte) bool {
		if src == 2 && dst == 1 {
			if proto == message.ECRBC {
				m, err := message.DeserializeReplicaMessage(innerMsg)
				return err == nil && m.Mtype == message.RBC_SEND
			}
			if proto == message.RBC {
				m, err := message.DeserializeWRBCMessage(innerMsg)
				return err == nil && m.Mtype == message.RBC_SEND
			}
		}
		return false
	})

	honest := []int{1, 2, 3}
	for ep := 1; ep <= 5; ep++ {
		for i := 0; i < 4; i++ {
			replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("byz-ep%d-node%d", ep, i)))
		}
		verifyAgreement(t, ctx, replicas, honest, ep, 3)
	}
}

func TestFINSevenNodeTwoCrashes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// n = 7, f = 2, quorum = 5, RS dataShards = 3
	cfg := buildTestConfig(7, ProtoConst, 2, 0)
	net, replicas := startInMemoryCluster(t, ctx, cfg)
	net.SetOffline(5, true)
	net.SetOffline(6, true)

	live := []int{0, 1, 2, 3, 4}
	for ep := 1; ep <= 3; ep++ {
		for _, idx := range live {
			replicas[idx].HandleClientRequest(false, []byte(fmt.Sprintf("n7-ep%d-node%d", ep, idx)))
		}
		verifyAgreement(t, ctx, replicas, live, ep, 5)
	}
}
