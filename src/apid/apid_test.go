package apid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/broadcast/ra"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/ecdsa"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fastAPIDTestNode struct {
	coin   *coin.Engine
	aba    *pisa.Engine
	fastRA *ra.FastCTEngine
	fast   *FastAPIDEngine
}

func (h *fastAPIDTestNode) HandleClientRequest(bool, []byte) {}
func (h *fastAPIDTestNode) HandleRBCMsg(raw []byte) {
	if h.fastRA != nil {
		h.fastRA.HandleMsg(raw)
	}
}
func (h *fastAPIDTestNode) HandleECRBCMsg(raw []byte) {
	if h.fast != nil {
		h.fast.HandleMsg(raw)
	}
}
func (h *fastAPIDTestNode) HandleMVBAMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok || len(env.Msg) < 4 {
		return
	}
	b := env.Msg
	if b[0] == 'R' && b[1] == 'R' && b[2] == 'A' {
		if h.fastRA != nil {
			h.fastRA.HandleMsg(raw)
		}
		return
	}
	if h.fast != nil {
		h.fast.HandleMsg(raw)
	}
}
func (h *fastAPIDTestNode) HandleABAMsg(raw []byte) {
	if h.aba != nil {
		h.aba.HandleABAMsg(raw)
	}
}
func (h *fastAPIDTestNode) HandlePRFMsg(raw []byte) {
	if h.coin != nil {
		h.coin.HandleCoinMsg(raw)
	}
}

func setupFastAPIDCluster(ctx context.Context, n int, grace time.Duration) ([]*fastAPIDTestNode, []*cryptolib.Crypto, *communication.InMemoryNetwork) {
	q := quorum.NewParams(n)
	cryptoSuite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)
	nodes := make([]*fastAPIDTestNode, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), cryptoSuite[i])
		lg := logging.NewDiscardLogger()
		cn := coin.NewEngine(int64(i), n, q, cryptoSuite[i], tr, lg, false)
		raba := pisa.NewEngine(ctx, int64(i), n, nil, q, cryptoSuite[i], tr, cn, lg, true)
		fastRA := ra.NewFastCTEngine(int64(i), n, message.RBC, message.MVBA, cryptoSuite[i], tr, lg)
		fast := NewFastAPIDEngine(int64(i), n, message.ECRBC, message.MVBA, cryptoSuite[i], tr, fastRA, raba, lg)
		fast.SetMissingSlotGrace(grace)
		nd := &fastAPIDTestNode{coin: cn, aba: raba, fastRA: fastRA, fast: fast}
		nodes[i] = nd
		net.Register(int64(i), cryptoSuite[i], nd)
	}
	return nodes, cryptoSuite, net
}

func TestFastAPIDZeroRSGraceUpgradeSlowPathAndByzantineSafety(t *testing.T) {
	t.Run("ZeroRSFastPath_MultiSlot_ZeroShardOrBotMessages", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		const n = 4
		nodes, _, net := setupFastAPIDCluster(ctx, n, 15*time.Millisecond)

		var slowMsgs atomic.Int64
		net.SetDropFilter(func(_ int64, _ int64, _ message.ProtocolType, inner []byte) bool {
			if am, err := message.DeserializeAPIDMessage(inner); err == nil &&
				(am.Mtype == message.APID_FAST_FWD_BOT || am.Mtype == message.APID_FAST_FWD_SHARD) {
				slowMsgs.Add(1)
			}
			if rm, err := message.DeserializeRAMessage(inner); err == nil &&
				(rm.Mtype == message.RA_FAST_ECHO_FRAG || rm.Mtype == message.RA_FAST_FRAG_REQ || rm.Mtype == message.RA_FAST_FRAG_RESP) {
				slowMsgs.Add(1)
			}
			return false
		})

		slots := [][]byte{
			[]byte("fast-apid-slot-1-payload"),
			[]byte("fast-apid-slot-2-medium-payload-zero-rs"),
			[]byte("fast-apid-slot-3-tail"),
		}
		for idx, blk := range slots {
			nodes[0].fast.Disperse(idx+1, blk)
		}
		time.Sleep(15 * time.Millisecond)

		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				got, isBot, err := nodes[idx].fast.RecoverBundle(ctx, 10, 0, 1, 3, 10*n)
				if err != nil || isBot || len(got) != 3 {
					t.Errorf("replica %d RecoverBundle failed: isBot=%v len=%d err=%v", idx, isBot, len(got), err)
					return
				}
				for s := 0; s < 3; s++ {
					if !bytes.Equal(got[s], slots[s]) {
						t.Errorf("replica %d slot %d mismatch", idx, s)
					}
				}
			}(i)
		}
		wg.Wait()
		if slowMsgs.Load() != 0 {
			t.Fatalf("expected 0 slow-path/RS messages on normal fast path, got %d", slowMsgs.Load())
		}
	})

	t.Run("GraceWindow_AbsorbsInFlightSend_ZeroBotZeroRS", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		const n = 4
		nodes, cryptoSuite, net := setupFastAPIDCluster(ctx, n, 120*time.Millisecond)

		payload := []byte("trans-oceanic-inflight-slot-payload")
		var delayedRaw []byte
		var slowMsgs atomic.Int64
		net.SetDropFilter(func(src, dst int64, proto message.ProtocolType, inner []byte) bool {
			if proto == message.ECRBC && src == 0 && dst == 2 {
				if am, err := message.DeserializeAPIDMessage(inner); err == nil && am.Mtype == message.APID_FAST_SEND {
					cp := make([]byte, len(inner))
					copy(cp, inner)
					delayedRaw = cp
					return true
				}
			}
			if am, err := message.DeserializeAPIDMessage(inner); err == nil &&
				(am.Mtype == message.APID_FAST_FWD_BOT || am.Mtype == message.APID_FAST_FWD_SHARD) {
				slowMsgs.Add(1)
			}
			if rm, err := message.DeserializeRAMessage(inner); err == nil &&
				(rm.Mtype == message.RA_FAST_ECHO_FRAG || rm.Mtype == message.RA_FAST_FRAG_REQ || rm.Mtype == message.RA_FAST_FRAG_RESP) {
				slowMsgs.Add(1)
			}
			return false
		})

		nodes[0].fast.Disperse(1, payload)
		time.Sleep(10 * time.Millisecond)

		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				got, isBot, err := nodes[idx].fast.RecoverBundle(ctx, 20, 0, 1, 1, 20*n)
				if err != nil || isBot || len(got) != 1 || !bytes.Equal(got[0], payload) {
					t.Errorf("replica %d failed grace-upgraded RecoverBundle: isBot=%v err=%v", idx, isBot, err)
				}
			}(i)
		}

		// Deliver the in-flight SEND to node 2 after 25ms (well within the 120ms grace window).
		time.Sleep(25 * time.Millisecond)
		wrapped, err := message.WrapWithMAC(cryptoSuite[0], 2, delayedRaw)
		if err != nil {
			t.Fatal(err)
		}
		nodes[2].HandleECRBCMsg(wrapped)

		wg.Wait()
		if slowMsgs.Load() != 0 {
			t.Fatalf("expected late in-flight SEND within grace window to upgrade with 0 FWD_BOT/shard msgs, got %d", slowMsgs.Load())
		}
	})

	t.Run("ExtremePartialDispersal_OneHonestHolder_ResistsByzantineFakeShardPoisoning", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		const n = 4
		const f = 1
		nodes, cryptoSuite, net := setupFastAPIDCluster(ctx, n, 10*time.Millisecond)

		// Byzantine dealer 3 sends real APID_FAST_SEND ONLY to honest node 0; nodes 1 and 2 miss SEND!
		realVal := []byte("partial-dispersal-only-node0-received-send")
		sum := sha256.Sum256(realVal)
		digest := sum[:]
		sig := cryptoSuite[3].ECDSA().Sign(ecdsa.FormatAPIDMsg(fastSigDomain, 3, 1, digest))

		tr3 := net.TransportFor(3, cryptoSuite[3])
		sendMsg := message.APIDMessage{
			Mtype:  message.APID_FAST_SEND,
			Epoch:  1,
			Source: 3,
			Dealer: 3,
			Digest: digest,
			Value:  realVal,
			Sig:    sig,
		}
		rawSend, _ := sendMsg.Serialize()
		tr3.SendTo(0, message.ECRBC, rawSend)
		time.Sleep(10 * time.Millisecond)

		// Before going offline, Byzantine node 3 ALSO injects a fake FWD_SHARD (valid Merkle proof for garbage bytes,
		// paired with the genuine (digest, sig)) to nodes 1 and 2 for recoveryID = 30!
		garbage := []byte("byzantine-garbage-preimage-wrong-sha256")
		fakeShards, _ := ecrbc.ErasureEncoding(garbage, f+1, n)
		fakeRoot, fakeProofs := cryptolib.BuildMerkleTree(fakeShards)
		for _, dst := range []int64{1, 2} {
			fakeFwd := message.APIDMessage{
				Mtype:     message.APID_FAST_FWD_SHARD,
				Instance:  30,
				Source:    3,
				Dealer:    3,
				StartSlot: 1,
				EndSlot:   1,
				Value:     digest,
				Slots: []message.APIDForwardSlot{{
					Root:     fakeRoot,
					Branch:   fakeProofs[dst],
					Fragment: fakeShards[dst],
					Sig:      sig,
				}},
			}
			rawFake, _ := fakeFwd.Serialize()
			tr3.SendTo(dst, message.ECRBC, rawFake)
		}
		time.Sleep(10 * time.Millisecond)
		net.SetOffline(3, true)

		var wg sync.WaitGroup
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				got, isBot, err := nodes[idx].fast.RecoverBundle(ctx, 30, 3, 1, 1, 30*n+3)
				if err != nil || isBot || len(got) != 1 || !bytes.Equal(got[0], realVal) {
					t.Errorf("honest replica %d failed partial-dispersal recovery under fake-shard attack: isBot=%v got=%q err=%v",
						idx, isBot, got, err)
				}
			}(i)
		}
		wg.Wait()
	})

	t.Run("EquivocationAtHistoricalSlot_UnanimouslyDecidesBot", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		const n = 4
		nodes, cryptoSuite, net := setupFastAPIDCluster(ctx, n, 10*time.Millisecond)

		tr3 := net.TransportFor(3, cryptoSuite[3])
		sendFast := func(dst int64, slot int, val []byte) {
			sum := sha256.Sum256(val)
			sig := cryptoSuite[3].ECDSA().Sign(ecdsa.FormatAPIDMsg(fastSigDomain, 3, slot, sum[:]))
			m := message.APIDMessage{
				Mtype:  message.APID_FAST_SEND,
				Epoch:  slot,
				Source: 3,
				Dealer: 3,
				Digest: sum[:],
				Value:  val,
				Sig:    sig,
			}
			raw, _ := m.Serialize()
			tr3.SendTo(dst, message.ECRBC, raw)
		}
		sendFast(0, 1, []byte("byz-fast-slot1-A"))
		sendFast(1, 1, []byte("byz-fast-slot1-A"))
		sendFast(2, 1, []byte("byz-fast-slot1-B"))
		for dst := int64(0); dst < 3; dst++ {
			sendFast(dst, 2, []byte("byz-fast-slot2-same"))
		}
		time.Sleep(15 * time.Millisecond)
		net.SetOffline(3, true)

		var wg sync.WaitGroup
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, isBot, err := nodes[idx].fast.RecoverBundle(ctx, 40, 3, 1, 2, 40*n+3)
				if err != nil || !isBot {
					t.Errorf("replica %d expected ⊥ on equivocation, got isBot=%v err=%v", idx, isBot, err)
				}
			}(i)
		}
		wg.Wait()
	})

	t.Run("EchoFullQuorumFallback_PullsRAFragsWithoutFwdBotStorm", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		const n = 4
		nodes, _, net := setupFastAPIDCluster(ctx, n, 15*time.Millisecond)

		var botOrFwdShardMsgs atomic.Int64
		var raFragResps atomic.Int64
		payload := []byte("quorum-echo-full-selective-omission-to-node2")
		net.SetDropFilter(func(src, dst int64, proto message.ProtocolType, inner []byte) bool {
			// Drop APID_FAST_SEND permanently from dealer 0 to slow/omitted replica 2, while 0, 1, 3 receive it (quorum = 3).
			if proto == message.ECRBC && src == 0 && dst == 2 {
				if am, err := message.DeserializeAPIDMessage(inner); err == nil && am.Mtype == message.APID_FAST_SEND {
					return true
				}
			}
			if am, err := message.DeserializeAPIDMessage(inner); err == nil &&
				(am.Mtype == message.APID_FAST_FWD_BOT || am.Mtype == message.APID_FAST_FWD_SHARD) {
				botOrFwdShardMsgs.Add(1)
			}
			if rm, err := message.DeserializeRAMessage(inner); err == nil && rm.Mtype == message.RA_FAST_FRAG_RESP {
				raFragResps.Add(1)
			}
			return false
		})

		nodes[0].fast.Disperse(1, payload)
		time.Sleep(10 * time.Millisecond)

		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				got, isBot, err := nodes[idx].fast.RecoverBundle(ctx, 50, 0, 1, 1, 50*n)
				if err != nil || isBot || len(got) != 1 || !bytes.Equal(got[0], payload) {
					t.Errorf("replica %d failed EchoFullQuorum fallback: isBot=%v err=%v", idx, isBot, err)
				}
			}(i)
		}
		wg.Wait()
		if botOrFwdShardMsgs.Load() != 0 {
			t.Fatalf("expected 0 duplicate APID_FAST_FWD_BOT/FWD_SHARD msgs when RA_FAST_ECHO_FULL quorum exists, got %d", botOrFwdShardMsgs.Load())
		}
		if raFragResps.Load() == 0 {
			t.Fatalf("expected missing replica 2 to recover via RA_FAST_FRAG_RESP")
		}
	})

	t.Run("AdaptiveWANGrace_ScalesWithObservedPayloadAndMissingSlots", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		nodes, _, _ := setupFastAPIDCluster(ctx, 31, 600*time.Millisecond)
		f0 := nodes[0].fast
		f0.SetAdaptiveWANGrace(true)
		f0.observeSlotBytes(2560 * 1024) // ~2.5 MiB (b = 10000)

		g1, tot1 := f0.computeMissingGrace(1, 1, 1)
		g2, tot2 := f0.computeMissingGrace(1, 1, 2)
		if g1 < 1800*time.Millisecond || g2 <= g1 || tot2 <= g2 {
			t.Fatalf("unexpected adaptive WAN grace durations: 1-slot=(%v,%v) 2-slot=(%v,%v)", g1, tot1, g2, tot2)
		}
	})
}
