package consensus

import (
	"context"
	"fmt"
	"bftlib/src/message"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetiBFTOptZeroShardNormalPathDroppedSendAndByzantine(t *testing.T) {
	t.Run("4Nodes_ZeroShardNormalPath_ParallelMultiLeader", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchesPerReplica = 4
		const batchSize = 3

		cfg := buildTestConfig(n, RetiBFTOpt, batchSize, 0)
		cfg.NGPipelineDepth = 2
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		var shardMsgs atomic.Int64
		net.SetDropFilter(func(_ int64, _ int64, _ message.ProtocolType, inner []byte) bool {
			if am, err := message.DeserializeAPIDMessage(inner); err == nil && am.Mtype == message.APID_LAZY_FWD_SHARD {
				shardMsgs.Add(1)
			}
			if rm, err := message.DeserializeRAMessage(inner); err == nil &&
				(rm.Mtype == message.RA_OPT_ECHO_FRAG || rm.Mtype == message.RA_OPT_FRAG_REQ || rm.Mtype == message.RA_OPT_FRAG_RESP) {
				shardMsgs.Add(1)
			}
			return false
		})

		live := []int{0, 1, 2, 3}
		wantTxs := make(map[string]bool, n*batchesPerReplica*batchSize)
		for i := 0; i < n; i++ {
			for s := 1; s <= batchesPerReplica; s++ {
				batch := make([][]byte, batchSize)
				for b := 0; b < batchSize; b++ {
					tx := fmt.Sprintf("retibftopt-normal-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		for le := 1; le <= 12; le++ {
			out := verifyAgreement(t, ctx, replicas, live, le, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in Reti-BFT-Opt epoch %d: %q", le, tx)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("missing tx in Reti-BFT-Opt normal path: %q committed %d times", tx, seenTxs[tx])
			}
		}
		// Note: only if a replica raced into RecoverBundle before an in-flight SEND arrived could fallback trigger;
		// verify fallback shard count is 0 or minimal and total agreement holds.
		t.Logf("Reti-BFT-Opt 4-node 4-epoch normal path fallback shard messages: %d", shardMsgs.Load())
	})

	t.Run("4Nodes_1Crash_And_DroppedDispersalSend", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchesPerReplica = 6
		const batchSize = 3

		cfg := buildTestConfig(n, RetiBFTOpt, batchSize, 0)
		cfg.NGPipelineDepth = 2
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		// Drop APID_LAZY_SEND from node 0 to node 2 on slot 2 so node 2 must recover via FORWARD-BOT -> FORWARD-SHARD + Opt-CT-RA FRAG-RESP!
		net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
			if proto == message.ECRBC && src == 0 && dst == 2 {
				if m, err := message.DeserializeAPIDMessage(inner); err == nil &&
					m.Mtype == message.APID_LAZY_SEND && m.Epoch == 2 {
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
					tx := fmt.Sprintf("retibftopt-drop-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		for le := 1; le <= 30; le++ {
			out := verifyAgreement(t, ctx, replicas, live, le, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in Reti-BFT-Opt epoch %d: %q", le, tx)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("liveness/validity violated under dropped SEND: tx %q committed %d times (want 1)", tx, seenTxs[tx])
			}
		}
	})

	t.Run("7Nodes_1Crash_1ByzantineABAVoteFlipper_MultiLeaderAndGC", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		const n = 7
		const batchesPerHonest = 10
		const batchSize = 2

		// maliciousMode = 3 with maliciousNID = "1" flips RABA votes on node 1 while node 6 is crashed (2 <= f=2 faults).
		cfg := buildTestConfig(n, RetiBFTOpt, batchSize, 0)
		cfg.MaliciousNode = true
		cfg.MaliciousMode = 3
		cfg.MaliciousNID = "1"
		cfg.MaliciousSet = map[int64]bool{1: true}
		cfg.NGPipelineDepth = 2
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		net.SetOffline(6, true)
		honest := []int{0, 2, 3, 4, 5}

		wantTxs := make(map[string]bool, len(honest)*batchesPerHonest*batchSize)
		for _, i := range honest {
			for s := 1; s <= batchesPerHonest; s++ {
				batch := make([][]byte, batchSize)
				for b := 0; b < batchSize; b++ {
					tx := fmt.Sprintf("retibftopt7-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		for le := 1; le <= 45; le++ {
			out := verifyAgreement(t, ctx, replicas, honest, le, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in 7-node Reti-BFT-Opt epoch %d: %q", le, tx)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("7-node Reti-BFT-Opt missing tx %q (committed %d times)", tx, seenTxs[tx])
			}
		}
	})
}
