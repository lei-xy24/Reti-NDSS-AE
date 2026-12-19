package consensus

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/broadcast/apdb"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/mvba/dumbomvba"
	"bftlib/src/mvba/smvba"
	"bftlib/src/quorum"
	"sync"
	"testing"
	"time"
)

type dumboMVBATestNode struct {
	apdbEng  *apdb.Engine
	smvbaEng *smvba.Engine
}

func (n *dumboMVBATestNode) HandleClientRequest(bool, []byte) {}
func (n *dumboMVBATestNode) HandleRBCMsg(raw []byte)          { n.apdbEng.HandleMsg(raw) }
func (n *dumboMVBATestNode) HandleECRBCMsg([]byte)            {}
func (n *dumboMVBATestNode) HandleMVBAMsg(raw []byte)         { n.smvbaEng.HandleMsg(raw) }
func (n *dumboMVBATestNode) HandleABAMsg([]byte)              {}
func (n *dumboMVBATestNode) HandlePRFMsg([]byte)              {}

func TestDumboMVBAByzantineInvalidDispersalExclusionRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	// Find which leader Election(epoch=1 => smvbaID=1001, view=1) elects so we make THAT node
	// disperse an invalid payload into APDB.PD, forcing APDB.RC + predicate rejection => excludedSenders retry!
	coinInput := []byte("SMVBA-COIN:\x00\x00\x00\x00\x00\x00\x03\xe9\x00\x00\x00\x00\x00\x00\x00\x01") // 1001, 1
	shares := make(map[int64][]byte, 3)
	for i := 0; i < 3; i++ {
		shares[int64(i)] = suite[i].BLS().CoinSignShare(coinInput)
	}
	_, badDealer, _, ok := suite[0].BLS().TryCombineCoin(coinInput, shares)
	if !ok {
		t.Fatalf("failed to compute attempt-0 leader")
	}

	apdbs := make([]*apdb.Engine, n)
	smvbas := make([]*smvba.Engine, n)
	dmvbas := make([]*dumbomvba.Engine, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		apdbs[i] = apdb.NewEngine(int64(i), n, suite[i], tr, logging.NewDiscardLogger())
		smvbas[i] = smvba.NewEngine(ctx, int64(i), n, suite[i], tr, logging.NewDiscardLogger())
		dmvbas[i] = dumbomvba.NewEngine(n, apdbs[i], smvbas[i])
		net.Register(int64(i), suite[i], &dumboMVBATestNode{apdbEng: apdbs[i], smvbaEng: smvbas[i]})
	}

	predicate := func(v []byte) bool {
		return bytes.HasPrefix(v, []byte("HONEST-JUMBO-VEC-"))
	}

	var wg sync.WaitGroup
	results := make([][]byte, n)
	for i := 0; i < n; i++ {
		id := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if id == badDealer {
				// Simulate Byzantine dealer dispersing garbage that passes Merkle tree PD, wins attempt 0 sMVBA,
				// and fails external predicate on honest nodes after APDB.RC, triggering excludedSenders retry!
				garbage := []byte("BYZANTINE-GARBAGE-PAYLOAD-FAILS-PREDICATE")
				_, _ = dmvbas[id].ProposeAndWait(ctx, 1, garbage, nil)
				return
			}
			honestInput := []byte(fmt.Sprintf("HONEST-JUMBO-VEC-%d", id))
			decided, err := dmvbas[id].ProposeAndWait(ctx, 1, honestInput, predicate)
			if err != nil {
				t.Errorf("honest node %d Dumbo-MVBA failed: %v", id, err)
				return
			}
			results[id] = decided
		}()
	}
	wg.Wait()

	var ref []byte
	for i := 0; i < n; i++ {
		if i == badDealer {
			continue
		}
		if !predicate(results[i]) {
			t.Fatalf("honest node %d decided invalid payload %q", i, results[i])
		}
		if ref == nil {
			ref = results[i]
		} else if !bytes.Equal(ref, results[i]) {
			t.Fatalf("honest agreement mismatch after retry: %q vs %q", ref, results[i])
		}
	}
}

func TestJUMBOPipeliningPullFairnessAndCrashTolerance(t *testing.T) {
	t.Run("MultiSlotPipeliningAndPullRecovery", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		const n = 4
		const slotsPerReplica = 10
		const batchSize = 2

		cfg := buildTestConfig(n, JUMBO, batchSize, 0)
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		// Drop QCBC_PROPOSAL for slot 3 from sender 1 to receiver 3 to test RS+Merkle Pull under JUMBO cross-QC AggSig!
		net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
			if proto == message.ECRBC && src == 1 && dst == 3 {
				if m, err := message.DeserializeQCBroadcastMessage(inner); err == nil &&
					m.Mtype == message.QCBC_PROPOSAL && m.Slot == 3 {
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
					tx := fmt.Sprintf("jumbo-s%d-slot%d-tx%d", i, s, b)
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
					t.Fatalf("duplicate tx committed in JUMBO epoch %d: %q", ep, tx)
				}
			}

			allDone := true
			needCarrierChains := 0
			for j := 0; j < n; j++ {
				if out.DecidedVector[j] < slotsPerReplica {
					allDone = false
				}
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
						[]byte(fmt.Sprintf("jumbo-flush-ep%d-n%d-0", ep, j)),
						[]byte(fmt.Sprintf("jumbo-flush-ep%d-n%d-1", ep, j)),
					}
					raw, _ := message.SerializeBatch(batch)
					replicas[j].HandleClientRequest(true, raw)
				}
			}
		}

		for tx := range wantTxs {
			if seenTxs[tx] != 1 {
				t.Fatalf("JUMBO strong validity violated: tx %q committed %d times", tx, seenTxs[tx])
			}
		}
	})

	t.Run("FairnessSpeedLimitWithCrash", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		cfg := buildTestConfig(4, JUMBO, 1, 0)
		cfg.FairnessBeta = 0.5
		net, replicas := startInMemoryCluster(t, ctx, cfg)
		net.SetOffline(3, true) // Crash replica 3

		for s := 1; s <= 24; s++ {
			replicas[0].HandleClientRequest(false, []byte(fmt.Sprintf("jumbo-fast0-s%d", s)))
		}
		for s := 1; s <= 12; s++ {
			replicas[1].HandleClientRequest(false, []byte(fmt.Sprintf("jumbo-norm1-s%d", s)))
			replicas[2].HandleClientRequest(false, []byte(fmt.Sprintf("jumbo-norm2-s%d", s)))
		}

		live := []int{0, 1, 2}
		prevOrdered := []int{0, 0, 0, 0}
		for ep := 1; ep <= 3; ep++ {
			out := verifyAgreement(t, ctx, replicas, live, ep, 3)
			maxD := 0
			minLiveD := 1 << 30
			for j := 0; j < 3; j++ {
				d := out.DecidedVector[j] - prevOrdered[j]
				if d > maxD {
					maxD = d
				}
				if d < minLiveD {
					minLiveD = d
				}
			}
			if maxD > 2*minLiveD {
				t.Fatalf("JUMBO epoch %d fairness bound violated: prev=%v, new=%v (maxD=%d > 2*minLiveD=%d)",
					ep, prevOrdered, out.DecidedVector, maxD, minLiveD)
			}
			prevOrdered = out.DecidedVector
			if out.DecidedVector[1] >= 12 || out.DecidedVector[2] >= 12 {
				for s := 1; s <= 4; s++ {
					replicas[1].HandleClientRequest(false, []byte(fmt.Sprintf("jumbo-extra1-ep%d-s%d", ep, s)))
					replicas[2].HandleClientRequest(false, []byte(fmt.Sprintf("jumbo-extra2-ep%d-s%d", ep, s)))
				}
			}
		}
	})

	for _, beta := range []float64{0.8, 0.9} {
		beta := beta
		t.Run(fmt.Sprintf("HighFairnessBeta_%.1f", beta), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()

			cfg := buildTestConfig(4, JUMBO, 2, 0)
			cfg.FairnessBeta = beta
			net, replicas := startInMemoryCluster(t, ctx, cfg)
			net.SetOffline(3, true) // Crash 1 of 4 replicas so (f+1)-th delta is the slowest honest chain

			for s := 1; s <= 20; s++ {
				b0 := [][]byte{[]byte(fmt.Sprintf("b%.1f-fast0-%d-a", beta, s)), []byte(fmt.Sprintf("b%.1f-fast0-%d-b", beta, s))}
				r0, _ := message.SerializeBatch(b0)
				replicas[0].HandleClientRequest(true, r0)
			}
			for s := 1; s <= 10; s++ {
				for j := 1; j <= 2; j++ {
					bj := [][]byte{[]byte(fmt.Sprintf("b%.1f-n%d-%d-a", beta, j, s)), []byte(fmt.Sprintf("b%.1f-n%d-%d-b", beta, j, s))}
					rj, _ := message.SerializeBatch(bj)
					replicas[j].HandleClientRequest(true, rj)
				}
			}

			live := []int{0, 1, 2}
			prevOrdered := []int{0, 0, 0, 0}
			for ep := 1; ep <= 4; ep++ {
				out := verifyAgreement(t, ctx, replicas, live, ep, 3)
				maxD := 0
				minLiveD := 1 << 30
				for j := 0; j < 3; j++ {
					d := out.DecidedVector[j] - prevOrdered[j]
					if d > maxD {
						maxD = d
					}
					if d < minLiveD {
						minLiveD = d
					}
				}
				if beta*float64(maxD) > float64(minLiveD)+1e-9 {
					t.Fatalf("JUMBO beta=%.1f epoch %d fairness violated: prev=%v new=%v (maxD=%d minLiveD=%d)",
						beta, ep, prevOrdered, out.DecidedVector, maxD, minLiveD)
				}
				prevOrdered = out.DecidedVector
			}
		})
	}
}
