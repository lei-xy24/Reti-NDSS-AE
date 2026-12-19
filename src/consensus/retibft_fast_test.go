package consensus

import (
	"context"
	"fmt"
	"bftlib/src/message"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetiBFTFastThreeMechanismsSafetyAndLiveness(t *testing.T) {
	t.Run("4Nodes_BoundedPipeline_ZeroRSFastPath", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchesPerReplica = 6
		const batchSize = 3

		cfg := buildTestConfig(n, RetiBFTFast, batchSize, 0)
		cfg.NGPipelineDepth = 1
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		var shardMsgs atomic.Int64
		net.SetDropFilter(func(_ int64, _ int64, _ message.ProtocolType, inner []byte) bool {
			if am, err := message.DeserializeAPIDMessage(inner); err == nil && am.Mtype == message.APID_FAST_FWD_SHARD {
				shardMsgs.Add(1)
			}
			if rm, err := message.DeserializeRAMessage(inner); err == nil &&
				(rm.Mtype == message.RA_FAST_ECHO_FRAG || rm.Mtype == message.RA_FAST_FRAG_REQ || rm.Mtype == message.RA_FAST_FRAG_RESP) {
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
					tx := fmt.Sprintf("retibftfast-normal-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		for le := 1; le <= 18; le++ {
			out := verifyAgreement(t, ctx, replicas, live, le, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in Reti-BFT-Fast epoch %d: %q", le, tx)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("missing tx in Reti-BFT-Fast normal path: %q committed %d times", tx, seenTxs[tx])
			}
		}
		if shardMsgs.Load() != 0 {
			t.Fatalf("expected 0 RS shard messages on Reti-BFT-Fast normal path with drain buffer + grace debounce, got %d", shardMsgs.Load())
		}
	})

	t.Run("4Nodes_DroppedDispersalSend_OnDemandRSFallbackAndSelfHealingRep", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchesPerReplica = 6
		const batchSize = 3

		cfg := buildTestConfig(n, RetiBFTFast, batchSize, 0)
		cfg.NGPipelineDepth = 1
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		// Drop APID_FAST_SEND from node 0 to node 2 on slot 2 so node 2 recovers via on-demand RS fallback
		// and self-heals its contiguous RETI_REP prefix upon commit.
		net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
			if proto == message.ECRBC && src == 0 && dst == 2 {
				if m, err := message.DeserializeAPIDMessage(inner); err == nil &&
					m.Mtype == message.APID_FAST_SEND && m.Epoch == 2 {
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
					tx := fmt.Sprintf("retibftfast-drop-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		for le := 1; le <= 25; le++ {
			out := verifyAgreement(t, ctx, replicas, live, le, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in Reti-BFT-Fast epoch %d: %q", le, tx)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("dropped-SEND liveness failed: tx %q committed %d times (want 1)", tx, seenTxs[tx])
			}
		}
	})

	t.Run("4Nodes_Mechanism3_AdaptivePrefixCap_CommitsLaggingPreCrashPrefix", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const liveBatches = 7
		const preCrashBatches = 2
		const batchSize = 3

		cfg := buildTestConfig(n, RetiBFTFast, batchSize, 0)
		cfg.NGPipelineDepth = 1
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		// Intercept node 3's slots 1..2 while live nodes [0,1,2] advance past le = 4, then deliver node 3's
		// slots 1..2 and crash node 3 permanently (so W[3]=1 while le >= 5 and slots 3..le do NOT exist!).
		type delayedMsg struct {
			dst   int64
			inner []byte
		}
		var mu sync.Mutex
		var held []delayedMsg
		net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
			if src == 3 && proto == message.ECRBC {
				if m, err := message.DeserializeAPIDMessage(inner); err == nil && m.Mtype == message.APID_FAST_SEND {
					if m.Epoch <= preCrashBatches && dst != 3 {
						cp := make([]byte, len(inner))
						copy(cp, inner)
						mu.Lock()
						held = append(held, delayedMsg{dst: dst, inner: cp})
						mu.Unlock()
					}
					return true
				}
			}
			return false
		})

		wantTxs := make(map[string]bool)
		for s := 1; s <= preCrashBatches; s++ {
			batch := make([][]byte, batchSize)
			for b := 0; b < batchSize; b++ {
				tx := fmt.Sprintf("retibftfast-lagcrash-node3-slot%d-tx%d", s, b)
				wantTxs[tx] = true
				batch[b] = []byte(tx)
			}
			raw, _ := message.SerializeBatch(batch)
			replicas[3].HandleClientRequest(true, raw)
		}
		time.Sleep(15 * time.Millisecond)
		net.SetOffline(3, true)

		live := []int{0, 1, 2}
		for _, i := range live {
			for s := 1; s <= liveBatches; s++ {
				batch := make([][]byte, batchSize)
				for b := 0; b < batchSize; b++ {
					tx := fmt.Sprintf("retibftfast-live-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		released := false
		for le := 1; le <= 30; le++ {
			out := verifyAgreement(t, ctx, replicas, live, le, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in Reti-BFT-Fast epoch %d: %q", le, tx)
				}
			}
			// Once le == 4 finishes (so le >= 5 >> preCrashBatches = 2), release node 3's delayed slots 1..2!
			if le == 4 && !released {
				released = true
				mu.Lock()
				toDeliver := append([]delayedMsg(nil), held...)
				mu.Unlock()
				for _, dm := range toDeliver {
					wrapped, err := message.WrapWithMAC(replicas[3].crypto, dm.dst, dm.inner)
					if err != nil {
						t.Fatal(err)
					}
					replicas[dm.dst].HandleECRBCMsg(wrapped)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("Mechanism 3 adaptive prefix cap failed to commit pre-crash tx %q (got %d, want 1)", tx, seenTxs[tx])
			}
		}
	})

	t.Run("7Nodes_1Crash_1Byzantine_FairLeaderCoverageAndGC", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		const n = 7
		const batchesPerHonest = 10
		const batchSize = 2

		cfg := buildTestConfig(n, RetiBFTFast, batchSize, 0)
		cfg.MaliciousNode = true
		cfg.MaliciousMode = 3
		cfg.MaliciousNID = "1"
		cfg.MaliciousSet = map[int64]bool{1: true}
		cfg.NGPipelineDepth = 1
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		net.SetOffline(6, true)
		honest := []int{0, 2, 3, 4, 5}

		wantTxs := make(map[string]bool, len(honest)*batchesPerHonest*batchSize)
		for _, i := range honest {
			for s := 1; s <= batchesPerHonest; s++ {
				batch := make([][]byte, batchSize)
				for b := 0; b < batchSize; b++ {
					tx := fmt.Sprintf("retibftfast7-node%d-slot%d-tx%d", i, s, b)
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
					t.Fatalf("duplicate tx committed in 7-node Reti-BFT-Fast epoch %d: %q", le, tx)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("7-node Reti-BFT-Fast missing tx %q (committed %d times)", tx, seenTxs[tx])
			}
		}
	})
}
