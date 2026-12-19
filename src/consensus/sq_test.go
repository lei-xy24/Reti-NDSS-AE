package consensus

import (
	"context"
	"fmt"
	"bftlib/src/message"
	"testing"
	"time"
)

func TestSQMultiEpochCrashDroppedProposeSyncAndByzantineABA(t *testing.T) {
	t.Run("4Nodes_1Crash_MultiBlockBatchDelivery", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchesPerHonest = 6
		const batchSize = 3

		cfg := buildTestConfig(n, SQ, batchSize, 0)
		cfg.NGPipelineDepth = 2
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		net.SetOffline(3, true)
		live := []int{0, 1, 2}

		wantTxs := make(map[string]bool, len(live)*batchesPerHonest*batchSize)
		for _, i := range live {
			for s := 1; s <= batchesPerHonest; s++ {
				batch := make([][]byte, batchSize)
				for b := 0; b < batchSize; b++ {
					tx := fmt.Sprintf("sq-crash-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, err := message.SerializeBatch(batch)
				if err != nil {
					t.Fatal(err)
				}
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		for ep := 1; ep <= 60; ep++ {
			out := verifyAgreement(t, ctx, replicas, live, ep, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in SQ epoch %d: %q", ep, tx)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("SQ liveness/validity violated: tx %q committed %d times (want 1)", tx, seenTxs[tx])
			}
		}
	})

	t.Run("4Nodes_DroppedPropose_ExchangeAndChainPullSync", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchesPerReplica = 5
		const batchSize = 3

		cfg := buildTestConfig(n, SQ, batchSize, 0)
		cfg.NGPipelineDepth = 2
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		// Drop PCBW_PROPOSE from node 0 to node 2 for epoch >= 2 so node 2 never directly receives
		// node 0's proposals 2..5 and must agree via hash-PCBW + Exchange + MBA and pull node 0's hash chain!
		net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
			if proto == message.ECRBC && src == 0 && dst == 2 {
				if m, err := message.DeserializeSQMessage(inner); err == nil &&
					m.Mtype == message.PCBW_PROPOSE && m.Epoch >= 2 {
					return true
				}
			}
			return false
		})

		live := []int{0, 1, 2, 3}
		wantTxs := make(map[string]bool, n*batchesPerReplica*batchSize)
		for i := 0; i < n; i++ {
			for s := 1; s <= batchesPerReplica; s++ {
				batch := make([][]byte, batchSize)
				for b := 0; b < batchSize; b++ {
					tx := fmt.Sprintf("sq-drop-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		for ep := 1; ep <= 60; ep++ {
			out := verifyAgreement(t, ctx, replicas, live, ep, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in SQ epoch %d: %q", ep, tx)
				}
			}
			if len(seenTxs) >= len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("SQ dropped-propose chain pull violated: tx %q committed %d times (want 1)", tx, seenTxs[tx])
			}
		}
	})
}
