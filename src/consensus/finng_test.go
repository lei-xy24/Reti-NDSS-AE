package consensus

import (
	"context"
	"fmt"
	"bftlib/src/message"
	"testing"
	"time"
)

func TestFINNGMultiSlotPipeliningTotalOrderAndStrongValidity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const n = 4
	const slotsPerReplica = 15
	const batchSize = 2

	cfg := buildTestConfig(n, FINNG, batchSize, 0)
	cfg.NGPipelineDepth = 2
	_, replicas := startInMemoryCluster(t, ctx, cfg)

	// Flood 15 batches (30 unique transactions) into EACH of the 4 replicas simultaneously.
	wantTxs := make(map[string]bool, n*slotsPerReplica*batchSize)
	for i := 0; i < n; i++ {
		for s := 1; s <= slotsPerReplica; s++ {
			batch := make([][]byte, batchSize)
			for b := 0; b < batchSize; b++ {
				tx := fmt.Sprintf("finng-sender%d-slot%d-tx%d", i, s, b)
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

	// Because FIN-MVBA-Q has 1/2 quality and broadcasts stream concurrently,
	// keep reading blocks ep = 1, 2, ... until all 4 senders reach ordered[j] == slotsPerReplica
	// (if the final <= f=1 tail slots remain after 3 senders hit 15, push 1 extra dummy slot on others so n-f advance).
	live := []int{0, 1, 2, 3}
	seenTxs := make(map[string]int)

	for ep := 1; ep <= 40; ep++ {
		out := verifyAgreement(t, ctx, replicas, live, ep, 1)
		for _, req := range out.Requests {
			tx := string(req)
			seenTxs[tx]++
			if seenTxs[tx] > 1 {
				t.Fatalf("duplicate transaction committed in FIN-NG at epoch %d: %q", ep, tx)
			}
		}

		allTargetDone := true
		progressedCount := 0
		for j := 0; j < n; j++ {
			if out.DecidedVector[j] < slotsPerReplica {
				allTargetDone = false
			} else {
				progressedCount++
			}
		}
		if allTargetDone {
			break
		}
		// If >= n-f senders already finished all 15 slots while 1 slower sender is at <15,
		// feed 1 extra batch to the completed senders so >= n-f broadcasts continue advancing to flush the tail!
		if n-progressedCount < 3 {
			for j := 0; j < n; j++ {
				batch := [][]byte{
					[]byte(fmt.Sprintf("tail-flush-ep%d-node%d-a", ep, j)),
					[]byte(fmt.Sprintf("tail-flush-ep%d-node%d-b", ep, j)),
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

func TestFINNGByzantineVoterAndDroppedValPullRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Node 0 flips all RABA votes (MaliciousMode = 3).
	cfg := buildTestConfig(4, FINNG, 1, 3)
	net, replicas := startInMemoryCluster(t, ctx, cfg)

	// Drop BOTH data-plane wBRBC VALs (src=2 -> dst=1) AND control-plane avwBRBC VALs (src=3 -> dst=1),
	// exercising adaptive RS+Merkle pull AND FIN-MVBA-Q distribute recovery simultaneously!
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, innerMsg []byte) bool {
		if src == 2 && dst == 1 && proto == message.ECRBC {
			m, err := message.DeserializeWBRBCMessage(innerMsg)
			return err == nil && m.Mtype == message.RBC_SEND
		}
		if src == 3 && dst == 1 && proto == message.RBC {
			m, err := message.DeserializeWRBCMessage(innerMsg)
			return err == nil && m.Mtype == message.RBC_SEND
		}
		return false
	})

	honest := []int{1, 2, 3}
	for ep := 1; ep <= 5; ep++ {
		for i := 0; i < 4; i++ {
			replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("finng-byz-ep%d-node%d", ep, i)))
		}
		verifyAgreement(t, ctx, replicas, honest, ep, 3)
	}
}

func TestFINNGFairnessSpeedLimitWithCrash(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := buildTestConfig(4, FINNG, 1, 0)
	cfg.FairnessBeta = 0.5
	net, replicas := startInMemoryCluster(t, ctx, cfg)
	net.SetOffline(3, true) // Crash replica 3

	// Replica 0 floods 24 slots immediately, while replicas 1 and 2 submit 10 slots each.
	for s := 1; s <= 24; s++ {
		replicas[0].HandleClientRequest(false, []byte(fmt.Sprintf("fast-node0-s%d", s)))
	}
	for s := 1; s <= 10; s++ {
		replicas[1].HandleClientRequest(false, []byte(fmt.Sprintf("normal-node1-s%d", s)))
		replicas[2].HandleClientRequest(false, []byte(fmt.Sprintf("normal-node2-s%d", s)))
	}

	live := []int{0, 1, 2}
	prevOrdered := []int{0, 0, 0, 0}
	for ep := 1; ep <= 3; ep++ {
		out := verifyAgreement(t, ctx, replicas, live, ep, 3)
		// Verify fairness bound: maxDelta <= 2 * baseline (since beta = 0.5 => 1/beta = 2).
		maxD := 0
		minNonCrashD := 1 << 30
		for j := 0; j < 3; j++ {
			d := out.DecidedVector[j] - prevOrdered[j]
			if d > maxD {
				maxD = d
			}
			if d < minNonCrashD {
				minNonCrashD = d
			}
		}
		if maxD > 2*minNonCrashD {
			t.Fatalf("epoch %d fairness bound violated: prev=%v, new=%v (maxD=%d > 2*baseline=%d)",
				ep, prevOrdered, out.DecidedVector, maxD, minNonCrashD)
		}
		prevOrdered = out.DecidedVector
		if out.DecidedVector[1] >= 10 || out.DecidedVector[2] >= 10 {
			for s := 1; s <= 4; s++ {
				replicas[1].HandleClientRequest(false, []byte(fmt.Sprintf("extra-node1-ep%d-s%d", ep, s)))
				replicas[2].HandleClientRequest(false, []byte(fmt.Sprintf("extra-node2-ep%d-s%d", ep, s)))
			}
		}
	}
}
