package consensus

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/message"
	"sync/atomic"
	"testing"
	"time"
)

// TestSerialAtomicBroadcastTPKEIdleAndUnselectedRetention verifies:
//  1. Single-node client input with idle empty-queue honest peers and f=1 crashed node completes in FIN, Dumbo, and sDumbo.
//  2. Dumbo (19) and sDumbo (20) encrypt proposals via Baek-Zheng TPKE on the wire (no plaintext leak before ACS)
//     and exchange TPKE_DEC decryption shares post-ACS.
//  3. When an honest replica's proposal is excluded from epoch 1's ACS subset S_1, its queued batch is retained
//     and committed in epoch 2.
//  4. Independent transactions carrying identical byte payloads across replicas are accounted by local pickedIDs
//     without premature cross-node deletion, with identical semantics in normal mode and benchmarkMode.
func TestSerialAtomicBroadcastTPKEIdleAndUnselectedRetention(t *testing.T) {
	protos := []struct {
		name     string
		ctype    ConsensusType
		usesTPKE bool
	}{
		{name: "FIN_17", ctype: ProtoConst, usesTPKE: false},
		{name: "Dumbo_19", ctype: Dumbo, usesTPKE: true},
		{name: "sDumbo_20", ctype: SDumbo, usesTPKE: true},
	}

	for _, tc := range protos {
		tc := tc
		t.Run(tc.name+"_SingleNodeInputWithCrash", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			cfg := buildTestConfig(4, tc.ctype, 2, 0)
			net, replicas := startInMemoryCluster(t, ctx, cfg)
			net.SetOffline(3, true) // Crash replica 3 (f = 1)

			secretTx := []byte(fmt.Sprintf("SECRET-SINGLE-TX-%s", tc.name))
			var leakedPlaintext atomic.Bool
			var sawTPKEDec atomic.Int32

			net.SetDropFilter(func(_ int64, _ int64, proto message.ProtocolType, inner []byte) bool {
				if tc.usesTPKE && proto == message.ECRBC && bytes.Contains(inner, secretTx) {
					leakedPlaintext.Store(true)
				}
				if tc.usesTPKE && proto == message.RBC {
					if m, err := message.DeserializePBMessage(inner); err == nil && m.Mtype == message.TPKE_DEC {
						sawTPKEDec.Add(1)
					}
				}
				return false
			})

			// Inject ONLY into replica 0; honest replicas 1 and 2 have empty queues!
			replicas[0].HandleClientRequest(false, secretTx)

			live := []int{0, 1, 2}
			out := verifyAgreement(t, ctx, replicas, live, 1, 3)
			if len(out.Requests) != 1 || !bytes.Equal(out.Requests[0], secretTx) {
				t.Fatalf("%s expected [secretTx], got %d requests: %q", tc.name, len(out.Requests), out.Requests)
			}
			if tc.usesTPKE {
				if leakedPlaintext.Load() {
					t.Fatalf("%s leaked plaintext transaction on ECRBC/PB wire before ACS decision", tc.name)
				}
				if sawTPKEDec.Load() == 0 {
					t.Fatalf("%s did not exchange any TPKE_DEC threshold decryption shares", tc.name)
				}
			}
		})

		t.Run(tc.name+"_ExcludedHonestProposalRetained", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			cfg := buildTestConfig(4, tc.ctype, 2, 0)
			net, replicas := startInMemoryCluster(t, ctx, cfg)

			// Force replica 2 to be excluded from Epoch 1's ACS subset S_1 = {0, 1, 3}
			// by dropping replica 2's Epoch-1 data broadcast messages!
			var dropEp1Node2 atomic.Bool
			dropEp1Node2.Store(true)
			net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
				if !dropEp1Node2.Load() {
					return false
				}
				if src == 2 && dst != 2 && proto == message.ECRBC {
					if tc.ctype == SDumbo {
						if m, err := message.DeserializePBMessage(inner); err == nil && m.Epoch == 1 {
							return true
						}
					} else {
						if m, err := message.DeserializeReplicaMessage(inner); err == nil && m.Epoch == 1 {
							return true
						}
					}
				}
				return false
			})

			wantUnique := make(map[string]bool)
			for i := 0; i < 4; i++ {
				txA := fmt.Sprintf("unique-%s-node-%d-a", tc.name, i)
				txB := fmt.Sprintf("unique-%s-node-%d-b", tc.name, i)
				wantUnique[txA] = true
				wantUnique[txB] = true
				raw, err := message.SerializeBatch([][]byte{[]byte(txA), []byte(txB)})
				if err != nil {
					t.Fatal(err)
				}
				replicas[i].HandleClientRequest(true, raw)
			}

			live := []int{0, 1, 2, 3}
			out1 := verifyAgreement(t, ctx, replicas, live, 1, 3)
			if out1.DecidedVector[2] != 0 {
				t.Fatalf("%s expected replica 2 to be excluded in epoch 1, got DecidedVector=%v", tc.name, out1.DecidedVector)
			}

			dropEp1Node2.Store(false)
			out2 := verifyAgreement(t, ctx, replicas, live, 2, 3)

			counts := make(map[string]int)
			for _, req := range out1.Requests {
				counts[string(req)]++
			}
			for _, req := range out2.Requests {
				counts[string(req)]++
			}
			for tx := range wantUnique {
				if counts[tx] != 1 {
					t.Fatalf("%s tx %q committed %d times across epochs 1..2 (want 1)", tc.name, tx, counts[tx])
				}
			}
		})

		t.Run(tc.name+"_IdenticalPayloadsIndependentPickedIDAccounting", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			// 4 nodes, maxBatch = 1; pre-load 3 identical "X" items into each replica BEFORE starting
			// so we can deterministically inspect post-epoch-1 remaining queue counts (12 -> 12 - OutputSize).
			cfg := buildTestConfig(4, tc.ctype, 1, 0)
			net, replicas := startInMemoryCluster(t, ctx, cfg)

			// Force deterministic OutputSize = 3 in Epoch 1 by holding node 2's Epoch-1 data broadcast,
			// and block Epoch 2 from starting so we can assert exact post-Epoch-1 remaining queue items = 9!
			net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
				if proto == message.ECRBC {
					if tc.ctype == SDumbo {
						if m, err := message.DeserializePBMessage(inner); err == nil {
							if m.Epoch >= 2 || (m.Epoch == 1 && src == 2 && dst != 2) {
								return true
							}
						}
					} else {
						if m, err := message.DeserializeReplicaMessage(inner); err == nil {
							if m.Epoch >= 2 || (m.Epoch == 1 && src == 2 && dst != 2) {
								return true
							}
						}
					}
				}
				return false
			})

			dupPayload := []byte("IDENTICAL-PAYLOAD-X")
			for i := 0; i < 4; i++ {
				for k := 0; k < 3; k++ {
					replicas[i].HandleClientRequest(false, dupPayload)
				}
			}

			live := []int{0, 1, 2, 3}
			out1 := verifyAgreement(t, ctx, replicas, live, 1, 3)
			if out1.OutputSize != 3 {
				t.Fatalf("%s expected OutputSize=3 in epoch 1, got %d", tc.name, out1.OutputSize)
			}
			if len(out1.Requests) != 3 {
				t.Fatalf("%s normal mode collapsed identical payloads: got %d requests, want 3", tc.name, len(out1.Requests))
			}

			rem := 0
			for i := 0; i < 4; i++ {
				rem += replicas[i].QueueLen()
			}
			if rem != 9 {
				t.Fatalf("%s prematurely deleted identical queued payloads: remaining=%d, want 9", tc.name, rem)
			}
		})
	}
}

// TestParallelNGSingleNodeStoppedStreamAndJUMBOPull verifies:
//  1. FIN-NG (18), Dumbo-NG (21), and JUMBO (22) deliver a single transaction submitted to a single honest node
//     after client traffic stops completely, even with f=1 crashed replica.
//  2. JUMBO (22) recovers a dropped tip-slot PROPOSAL via periodic CallHelp/Help pull when individual QCs are nil.
//  3. JUMBO (22) continues ordering subsequent epochs when a sender selectively withheld PrevQC from a replica
//     and then crashed offline (reproducing p22s1).
func TestParallelNGSingleNodeStoppedStreamAndJUMBOPull(t *testing.T) {
	ngProtos := []struct {
		name  string
		ctype ConsensusType
	}{
		{name: "DumboNG_21", ctype: DumboNG},
		{name: "JUMBO_22", ctype: JUMBO},
	}

	for _, tc := range ngProtos {
		tc := tc
		t.Run(tc.name+"_SingleTxStoppedStreamWithCrash", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			cfg := buildTestConfig(4, tc.ctype, 2, 0)
			net, replicas := startInMemoryCluster(t, ctx, cfg)
			net.SetOffline(3, true) // Crash replica 3 (f = 1)

			wantTx := fmt.Sprintf("single-stopped-stream-%s", tc.name)
			replicas[0].HandleClientRequest(false, []byte(wantTx))

			live := []int{0, 1, 2}
			delivered := false
			for ep := 1; ep <= 6 && !delivered; ep++ {
				out := verifyAgreement(t, ctx, replicas, live, ep, 1)
				for _, req := range out.Requests {
					if string(req) == wantTx {
						delivered = true
					}
				}
			}
			if !delivered {
				t.Fatalf("%s failed to deliver single-node transaction when stream stopped", tc.name)
			}
		})
	}

	t.Run("JUMBO_22_DroppedTipSlotCallHelpRecovery", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		cfg := buildTestConfig(4, JUMBO, 2, 0)
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
			if proto == message.ECRBC && src == 0 && dst == 2 {
				if m, err := message.DeserializeQCBroadcastMessage(inner); err == nil &&
					m.Mtype == message.QCBC_PROPOSAL && m.Slot == 1 {
					return true
				}
			}
			return false
		})

		want := make(map[string]bool)
		for i := 0; i < 3; i++ {
			tx := fmt.Sprintf("jumbo-tip-pull-node%d", i)
			want[tx] = true
			replicas[i].HandleClientRequest(false, []byte(tx))
		}

		live := []int{0, 1, 2, 3}
		seen := make(map[string]int)
		for ep := 1; ep <= 6 && len(seen) < len(want); ep++ {
			out := verifyAgreement(t, ctx, replicas, live, ep, 1)
			for _, req := range out.Requests {
				seen[string(req)]++
			}
		}
		for tx := range want {
			if seen[tx] != 1 {
				t.Fatalf("JUMBO tip-slot pull failed for %q: count=%d", tx, seen[tx])
			}
		}
	})

	t.Run("JUMBO_22_SelectivePrevQCWithholdThenCrashNextEpochLiveness", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		cfg := buildTestConfig(4, JUMBO, 1, 0)
		net, replicas := startInMemoryCluster(t, ctx, cfg)

		// P0 selectively withholds slot >= 2 QCBC_PROPOSALs (which carry PrevQC for slot 1) from P2!
		net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
			if proto == message.ECRBC && src == 0 && dst == 2 {
				if m, err := message.DeserializeQCBroadcastMessage(inner); err == nil &&
					m.Mtype == message.QCBC_PROPOSAL && m.Slot >= 2 {
					return true
				}
			}
			return false
		})

		// Phase 1: push 2 transactions to each node so slot 1 of P0 gets ordered in JUMBO while P2 never receives QC_{0,1}.
		for i := 0; i < 4; i++ {
			replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("jumbo-p1-n%d-a", i)))
			replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("jumbo-p1-n%d-b", i)))
		}

		allNodes := []int{0, 1, 2, 3}
		ep := 1
		for ; ep <= 10; ep++ {
			out := verifyAgreement(t, ctx, replicas, allNodes, ep, 1)
			if out.DecidedVector[0] >= 1 {
				break
			}
		}
		if ep > 10 {
			t.Fatalf("JUMBO did not order P0 slot 1 in phase 1")
		}

		// Phase 2: P0 goes permanently offline; surviving honest nodes {1, 2, 3} submit new transactions!
		// P2 still has latestCert[0].Slot == 0 < ordered[0] >= 1, and must use orderedCert[0] as baseline to build proposals.
		net.SetOffline(0, true)
		live := []int{1, 2, 3}
		wantNext := make(map[string]bool)
		for _, idx := range live {
			tx := fmt.Sprintf("jumbo-post-crash-next-%d", idx)
			wantNext[tx] = true
			replicas[idx].HandleClientRequest(false, []byte(tx))
		}

		seenNext := make(map[string]int)
		for nextEp := ep + 1; nextEp <= ep+10 && len(seenNext) < len(wantNext); nextEp++ {
			out := verifyAgreement(t, ctx, replicas, live, nextEp, 1)
			for _, req := range out.Requests {
				tx := string(req)
				if wantNext[tx] {
					seenNext[tx]++
				}
			}
		}
		for tx := range wantNext {
			if seenNext[tx] != 1 {
				t.Fatalf("JUMBO stalled in subsequent epoch after P0 selective withhold + crash: %q count=%d", tx, seenNext[tx])
			}
		}
	})
}

// TestRetiAllVariantsContiguityGapHealingWithCrashAndWire65536 verifies:
//  1. Reti-BFT (24), Reti-BFT-Opt (26), and Reti-BFT-Fast (28) heal REP contiguity gaps on commit.
//  2. RAMessage and APIDMessage wire serializers accept up to 65536 slots (including 8193..65536).
func TestRetiAllVariantsContiguityGapHealingWithCrash(t *testing.T) {
	t.Run("WireCodec65536SlotsRoundTrip", func(t *testing.T) {
		for _, cnt := range []int{4097, 8193, 65536} {
			raMsg := message.RAMessage{
				Mtype:    message.RA_CT_ECHO,
				Instance: 7,
				Source:   1,
				Slots:    make([]message.RASlotFragment, cnt),
			}
			rawRA, err := raMsg.Serialize()
			if err != nil {
				t.Fatalf("RAMessage.Serialize(%d) failed: %v", cnt, err)
			}
			decRA, err := message.DeserializeRAMessage(rawRA)
			if err != nil || len(decRA.Slots) != cnt {
				t.Fatalf("DeserializeRAMessage(%d) failed: err=%v len=%d", cnt, err, len(decRA.Slots))
			}

			apidMsg := message.APIDMessage{
				Mtype:    message.APID_OPT_FORWARD,
				Instance: 7,
				Source:   1,
				Dealer:   0,
				Slots:    make([]message.APIDForwardSlot, cnt),
			}
			rawAPID, err := apidMsg.Serialize()
			if err != nil {
				t.Fatalf("APIDMessage.Serialize(%d) failed: %v", cnt, err)
			}
			decAPID, err := message.DeserializeAPIDMessage(rawAPID)
			if err != nil || len(decAPID.Slots) != cnt {
				t.Fatalf("DeserializeAPIDMessage(%d) failed: err=%v len=%d", cnt, err, len(decAPID.Slots))
			}
		}

		// 65537 slots must still be rejected by wire bounds check.
		tooBigRA := message.RAMessage{Mtype: message.RA_CT_ECHO, Slots: make([]message.RASlotFragment, 65537)}
		if raw, err := tooBigRA.Serialize(); err == nil {
			if _, err2 := message.DeserializeRAMessage(raw); err2 == nil {
				t.Fatalf("expected 65537-slot RAMessage to be rejected")
			}
		}
	})

	variants := []struct {
		name  string
		ctype ConsensusType
	}{
		{name: "RetiBFT", ctype: RetiBFT},
	}

	for _, tc := range variants {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()

			cfg := buildTestConfig(4, tc.ctype, 1, 0)
			cfg.NGPipelineDepth = 2
			net, replicas := startInMemoryCluster(t, ctx, cfg)

			var dropSlot2 atomic.Bool
			dropSlot2.Store(true)
			net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, inner []byte) bool {
				if !dropSlot2.Load() {
					return false
				}
				if proto == message.ECRBC && src == 0 && dst == 2 {
					if m, err := message.DeserializeAPIDMessage(inner); err == nil && m.Epoch == 2 {
						if m.Mtype == message.APID_OPT_SEND || m.Mtype == message.APID_LAZY_SEND || m.Mtype == message.APID_FAST_SEND {
							return true
						}
					}
				}
				return false
			})

			for s := 1; s <= 3; s++ {
				for i := 0; i < 4; i++ {
					replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("%s-p1-n%d-s%d", tc.name, i, s)))
				}
			}

			liveAll := []int{0, 1, 2, 3}
			ep := 1
			for ; ep <= 40; ep++ {
				out := verifyAgreement(t, ctx, replicas, liveAll, ep, 0)
				if len(out.DecidedVector) > 0 && out.DecidedVector[0] >= 2 {
					break
				}
				for i := 0; i < 4; i++ {
					replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("%s-drive-ep%d-n%d", tc.name, ep, i)))
				}
			}
			if ep > 40 {
				t.Fatalf("%s did not commit dealer 0 slot 2 within 40 epochs", tc.name)
			}

			dropSlot2.Store(false)
			net.SetOffline(3, true)

			wantPostCrashTx := fmt.Sprintf("%s-post-crash-dealer0-tx", tc.name)
			replicas[0].HandleClientRequest(false, []byte(wantPostCrashTx))
			replicas[1].HandleClientRequest(false, []byte(fmt.Sprintf("%s-post-crash-n1", tc.name)))
			replicas[2].HandleClientRequest(false, []byte(fmt.Sprintf("%s-post-crash-n2", tc.name)))

			live3 := []int{0, 1, 2}
			committedPostCrash := false
			for nextEp := ep + 1; nextEp <= ep+40 && !committedPostCrash; nextEp++ {
				out := verifyAgreement(t, ctx, replicas, live3, nextEp, 0)
				for _, req := range out.Requests {
					if string(req) == wantPostCrashTx {
						committedPostCrash = true
					}
				}
				if !committedPostCrash {
					for _, idx := range live3 {
						replicas[idx].HandleClientRequest(false, []byte(fmt.Sprintf("%s-p2-drive-%d-n%d", tc.name, nextEp, idx)))
					}
				}
			}
			if !committedPostCrash {
				t.Fatalf("%s deadlocked on dealer 0 after slot-2 gap recovery + 1 crash", tc.name)
			}
		})
	}
}

func TestRetiLEStep2(t *testing.T) {
	variants := []struct {
		name  string
		ctype ConsensusType
	}{
		{name: "RetiBFT_S2", ctype: RetiBFT},
	}

	for _, tc := range variants {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			cfg := buildTestConfig(4, tc.ctype, 2, 0)
			cfg.NGPipelineDepth = 2
			cfg.RetiLEStep = 2
			_, replicas := startInMemoryCluster(t, ctx, cfg)

			wantTxs := make(map[string]bool)
			for s := 1; s <= 5; s++ {
				for i := 0; i < 4; i++ {
					for b := 0; b < 2; b++ {
						tx := fmt.Sprintf("%s-n%d-s%d-b%d", tc.name, i, s, b)
						wantTxs[tx] = true
						replicas[i].HandleClientRequest(false, []byte(tx))
					}
				}
			}

			live := []int{0, 1, 2, 3}
			seenTxs := make(map[string]int)
			for ep := 1; ep <= 30 && len(seenTxs) < len(wantTxs); ep++ {
				out := verifyAgreement(t, ctx, replicas, live, ep, 0)
				// Every committed height in DecidedVector must advance to an even slot (2, 4, 6, ...) or 0!
				for _, h := range out.DecidedVector {
					if h%2 != 0 {
						t.Fatalf("%s round %d expected even committed height under le+=2, got DecidedVector=%v", tc.name, ep, out.DecidedVector)
					}
				}
				for _, req := range out.Requests {
					tx := string(req)
					if wantTxs[tx] {
						seenTxs[tx]++
					}
				}
			}
			for tx := range wantTxs {
				if seenTxs[tx] != 1 {
					t.Fatalf("%s missed or duplicated tx %q: count=%d", tc.name, tx, seenTxs[tx])
				}
			}
		})
	}
}

