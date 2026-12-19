package consensus

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestDumboMultiEpochCrashAndByzantineAgreement(t *testing.T) {
	t.Run("4Nodes_1Crash_4Epochs", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const n = 4
		const batchSize = 3
		const epochs = 4

		cfg := buildTestConfig(n, Dumbo, batchSize, 0)
		net, replicas := startInMemoryCluster(t, ctx, cfg)
		net.SetOffline(3, true)

		live := []int{0, 1, 2}
		for ep := 1; ep <= epochs; ep++ {
			for _, i := range live {
				for b := 0; b < batchSize; b++ {
					replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("dumbo-ep%d-n%d-tx%d", ep, i, b)))
				}
			}
		}

		for ep := 1; ep <= epochs; ep++ {
			verifyAgreement(t, ctx, replicas, live, ep, 3)
		}
	})

	t.Run("7Nodes_2ByzantineFlippers_3Epochs", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		const n = 7
		const batchSize = 2
		const epochs = 3

		cfg := buildTestConfig(n, Dumbo, batchSize, 3)
		_, replicas := startInMemoryCluster(t, ctx, cfg)

		for ep := 1; ep <= epochs; ep++ {
			for i := 0; i < n; i++ {
				for b := 0; b < batchSize; b++ {
					replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("dumbo7-ep%d-n%d-tx%d", ep, i, b)))
				}
			}
		}

		honest := []int{2, 3, 4, 5, 6}
		for ep := 1; ep <= epochs; ep++ {
			verifyAgreement(t, ctx, replicas, honest, ep, 5)
		}
	})
}
