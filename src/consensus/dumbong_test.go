package consensus

import (
	"context"
	"fmt"
	"bftlib/src/message"
	"testing"
	"time"
)

func TestDumboNGConcurrentPipeliningPullAndCrashTolerance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	const n = 4
	const slotsPerReplica = 10
	const batchSize = 2

	cfg := buildTestConfig(n, DumboNG, batchSize, 0)
	net, replicas := startInMemoryCluster(t, ctx, cfg)

	// Drop QCBC_PROPOSAL for slot 2 from sender 0 to receiver 2, forcing receiver 2 to execute
	// Dumbo-NG Fig. 14-15 CallHelp/Help RS+Merkle recovery before voting on slot 3+ and ordering!
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
		if proto == message.ECRBC && src == 0 && dst == 2 {
			if m, err := message.DeserializeQCBroadcastMessage(inner); err == nil &&
				m.Mtype == message.QCBC_PROPOSAL && m.Slot == 2 {
				return true
			}
		}
		return false
	})

	wantTxs := make(map[string]bool, n*slotsPerReplica*batchSize)
	for i := 0; i < n; i++ {
		for s := 1; s <= slotsPerReplica; s++ {
			batch := make([][]byte, batchSize)
			for b := 0; b < batchSize; b++ {
				tx := fmt.Sprintf("dumbong-s%d-slot%d-tx%d", i, s, b)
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

	live := []int{0, 1, 2, 3}
	seenTxs := make(map[string]int)

	for ep := 1; ep <= 30; ep++ {
		out := verifyAgreement(t, ctx, replicas, live, ep, 1)
		for _, req := range out.Requests {
			tx := string(req)
			seenTxs[tx]++
			if seenTxs[tx] > 1 {
				t.Fatalf("duplicate tx committed in Dumbo-NG epoch %d: %q", ep, tx)
			}
		}

		allDone := true
		needCarrierChains := 0
		for j := 0; j < n; j++ {
			if out.DecidedVector[j] < slotsPerReplica {
				allDone = false
			}
			// Per Dumbo-NG Fig. 14 line 74, QC_s is piggybacked on PROPOSAL(s+1), so once chains reach
			// slotsPerReplica-1, feed one carrier batch so PROPOSAL(slotsPerReplica+1) carries QC_{slotsPerReplica}.
			if out.DecidedVector[j] >= slotsPerReplica-1 {
				needCarrierChains++
			}
		}
		if allDone {
			break
		}
		if n-needCarrierChains < 3 {
			for j := 0; j < n; j++ {
				batch := [][]byte{
					[]byte(fmt.Sprintf("dumbong-flush-ep%d-n%d-0", ep, j)),
					[]byte(fmt.Sprintf("dumbong-flush-ep%d-n%d-1", ep, j)),
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[j].HandleClientRequest(true, raw)
			}
		}
	}

	for tx := range wantTxs {
		if seenTxs[tx] != 1 {
			t.Fatalf("strong validity violated: tx %q committed %d times (want 1)", tx, seenTxs[tx])
		}
	}
}
