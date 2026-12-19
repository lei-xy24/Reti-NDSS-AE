package consensus

import (
	"context"
	"fmt"
	"bftlib/src/message"
	"testing"
	"time"
)

func TestSDumboMultiEpochCrashAndCallHelpRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const n = 4
	const batchSize = 3
	const epochs = 4

	cfg := buildTestConfig(n, SDumbo, batchSize, 0)
	net, replicas := startInMemoryCluster(t, ctx, cfg)

	// Drop PB_VAL from node 0 to node 2 (while nodes 0, 1, 3 still form the 2f+1=3 PB QC!),
	// forcing node 2 to execute sDumbo Algorithm 1 RS+Merkle CallHelp/Help recovery whenever node 0's batch is selected!
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
		if proto == message.ECRBC && src == 0 && dst == 2 {
			if m, err := message.DeserializePBMessage(inner); err == nil && m.Mtype == message.PB_VAL {
				return true
			}
		}
		return false
	})

	for ep := 1; ep <= epochs; ep++ {
		for i := 0; i < n; i++ {
			for b := 0; b < batchSize; b++ {
				replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("sdumbo-ep%d-n%d-tx%d", ep, i, b)))
			}
		}
	}

	live := []int{0, 1, 2, 3}
	for ep := 1; ep <= epochs; ep++ {
		verifyAgreement(t, ctx, replicas, live, ep, 3)
	}

	// Now crash node 3 and run Epoch 5 & 6 with 3 remaining honest nodes!
	net.SetDropFilter(nil)
	net.SetOffline(3, true)
	live3 := []int{0, 1, 2}
	for ep := 5; ep <= 6; ep++ {
		for _, i := range live3 {
			for b := 0; b < batchSize; b++ {
				replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("sdumbo-ep%d-n%d-tx%d", ep, i, b)))
			}
		}
	}
	for ep := 5; ep <= 6; ep++ {
		verifyAgreement(t, ctx, replicas, live3, ep, 3)
	}
}
