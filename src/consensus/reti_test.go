package consensus

import (
	"context"
	"fmt"
	"bftlib/src/message"
	"testing"
	"time"
)

func TestRetiBFTMultiBlockChainRecoveryDroppedSendAndCrash(t *testing.T) {
	t.Run("4Nodes_1Crash_MultiBlockChainRecovery", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchesPerHonest = 7
		const batchSize = 3

		cfg := buildTestConfig(n, RetiBFT, batchSize, 0)
		cfg.NGPipelineDepth = 2
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		net.SetOffline(3, true)
		live := []int{0, 1, 2}

		wantTxs := make(map[string]bool, len(live)*batchesPerHonest*batchSize)
		for _, i := range live {
			for s := 1; s <= batchesPerHonest; s++ {
				batch := make([][]byte, batchSize)
				for b := 0; b < batchSize; b++ {
					tx := fmt.Sprintf("retibft-crash-node%d-slot%d-tx%d", i, s, b)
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
		for le := 1; le <= 60; le++ {
			out := verifyAgreement(t, ctx, replicas, live, le, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in Reti-BFT epoch %d: %q", le, tx)
				}
			}
			if len(seenTxs) == len(wantTxs) {
				break
			}
		}
		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("liveness/validity violated in Reti-BFT: tx %q committed %d times (want 1)", tx, seenTxs[tx])
			}
		}
	})

	t.Run("4Nodes_DroppedDispersalSend_ErasureCodedForwardRecovery", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchesPerReplica = 6
		const batchSize = 3

		cfg := buildTestConfig(n, RetiBFT, batchSize, 0)
		cfg.NGPipelineDepth = 2
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		// Drop APID_OPT_SEND from node 0 to node 2 on slot 2 (while nodes 0, 1, 3 acknowledge REP to node 0),
		// so node 2 has V_{0,2} = ⊥ and must recover [W[0]..le] via erasure-coded FORWARD + CT-RA!
		net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
			if proto == message.ECRBC && src == 0 && dst == 2 {
				if m, err := message.DeserializeAPIDMessage(inner); err == nil &&
					m.Mtype == message.APID_OPT_SEND && m.Epoch == 2 {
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
					tx := fmt.Sprintf("retibft-drop-node%d-slot%d-tx%d", i, s, b)
					wantTxs[tx] = true
					batch[b] = []byte(tx)
				}
				raw, _ := message.SerializeBatch(batch)
				replicas[i].HandleClientRequest(true, raw)
			}
		}

		seenTxs := make(map[string]int)
		for le := 1; le <= 60; le++ {
			out := verifyAgreement(t, ctx, replicas, live, le, 0)
			for _, req := range out.Requests {
				tx := string(req)
				seenTxs[tx]++
				if seenTxs[tx] > 1 {
					t.Fatalf("duplicate tx committed in Reti-BFT epoch %d: %q", le, tx)
				}
			}
			// Node 2 never received slot 2 from node 0 directly, so node 0's progress stops at slot 1 ONLY for node 2's REP?
			// Wait: node 0 got REPs from 0, 1, 3 (3 = n-f!) for slots 1..6, so node 0 advances all the way to slot 6!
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
}
