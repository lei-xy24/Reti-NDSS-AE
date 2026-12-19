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

type lazyTestNode struct {
	coin  *coin.Engine
	aba   *pisa.Engine
	optRA *ra.OptCTEngine
	lazy  *LazyOptimizedEngine
}

func (h *lazyTestNode) HandleClientRequest(bool, []byte) {}
func (h *lazyTestNode) HandleRBCMsg(raw []byte) {
	if h.optRA != nil {
		h.optRA.HandleMsg(raw)
	}
}
func (h *lazyTestNode) HandleECRBCMsg(raw []byte) {
	if h.lazy != nil {
		h.lazy.HandleMsg(raw)
	}
}
func (h *lazyTestNode) HandleMVBAMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok || len(env.Msg) < 4 {
		return
	}
	if env.Msg[0] == 'R' && env.Msg[1] == 'R' && env.Msg[2] == 'A' {
		if h.optRA != nil {
			h.optRA.HandleMsg(raw)
		}
		return
	}
	if h.lazy != nil {
		h.lazy.HandleMsg(raw)
	}
}
func (h *lazyTestNode) HandleABAMsg(raw []byte) {
	if h.aba != nil {
		h.aba.HandleABAMsg(raw)
	}
}
func (h *lazyTestNode) HandlePRFMsg(raw []byte) {
	if h.coin != nil {
		h.coin.HandleCoinMsg(raw)
	}
}

func setupLazyCluster(ctx context.Context, n int) ([]*lazyTestNode, []*cryptolib.Crypto, *communication.InMemoryNetwork) {
	q := quorum.NewParams(n)
	cryptoSuite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)
	nodes := make([]*lazyTestNode, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), cryptoSuite[i])
		lg := logging.NewDiscardLogger()
		cn := coin.NewEngine(int64(i), n, q, cryptoSuite[i], tr, lg, false)
		raba := pisa.NewEngine(ctx, int64(i), n, nil, q, cryptoSuite[i], tr, cn, lg, true)
		optRA := ra.NewOptCTEngine(int64(i), n, message.RBC, message.MVBA, cryptoSuite[i], tr, lg)
		lazy := NewLazyOptimizedEngine(int64(i), n, message.ECRBC, message.MVBA, cryptoSuite[i], tr, optRA, raba, lg)
		nd := &lazyTestNode{coin: cn, aba: raba, optRA: optRA, lazy: lazy}
		nodes[i] = nd
		net.Register(int64(i), cryptoSuite[i], nd)
	}
	return nodes, cryptoSuite, net
}

func TestLazyOptimizedAPIDZeroShardNormalPathFallbackAndByzantine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	const n = 4
	const f = 1
	nodes, cryptoSuite, net := setupLazyCluster(ctx, n)

	// 1. Zero-shard normal path: all 4 replicas hold SEND; recovery must send ZERO shard messages on wire!
	slots1 := [][]byte{
		[]byte("lazy-normal-slot-1-payload"),
		[]byte("lazy-normal-slot-2-payload-larger"),
	}
	for sIdx, blk := range slots1 {
		nodes[0].lazy.Disperse(sIdx+1, blk)
	}
	time.Sleep(15 * time.Millisecond)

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

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			got, isBot, err := nodes[idx].lazy.RecoverBundle(ctx, 10, 0, 1, 2, 10*n+0)
			if err != nil || isBot || len(got) != 2 {
				t.Errorf("Case 1 replica %d failed: isBot=%v, len=%d, err=%v", idx, isBot, len(got), err)
				return
			}
			for s := 0; s < 2; s++ {
				if !bytes.Equal(got[s], slots1[s]) {
					t.Errorf("Case 1 replica %d slot %d mismatch", idx, s)
				}
			}
		}(i)
	}
	wg.Wait()
	net.SetDropFilter(nil)
	if gotShards := shardMsgs.Load(); gotShards != 0 {
		t.Fatalf("Case 1 normal path expected 0 shard messages on wire, got %d", gotShards)
	}

	// 2. Partial dispersal fallback: node 3 crashed, node 2 missed slot 3's SEND -> must recover via FORWARD-BOT -> FORWARD-SHARD + REQ-FRAG -> FRAG-RESP!
	net.SetOffline(3, true)
	slots2 := [][]byte{
		[]byte("lazy-fallback-block-1"),
		[]byte("lazy-fallback-block-2-medium"),
		[]byte("lazy-fallback-block-3-missed-by-2"),
	}
	for sIdx, blk := range slots2 {
		slotNum := sIdx + 1
		if slotNum == 3 {
			net.SetDropFilter(func(src, dst int64, proto message.ProtocolType, _ []byte) bool {
				return src == 1 && dst == 2 && proto == message.ECRBC
			})
		}
		nodes[1].lazy.Disperse(slotNum, blk)
		time.Sleep(15 * time.Millisecond)
		net.SetDropFilter(nil)
	}

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			got, isBot, err := nodes[idx].lazy.RecoverBundle(ctx, 20, 1, 1, 3, 20*n+1)
			if err != nil || isBot || len(got) != 3 {
				t.Errorf("Case 2 replica %d RecoverBundle failed: isBot=%v, len=%d, err=%v", idx, isBot, len(got), err)
				return
			}
			for s := 0; s < 3; s++ {
				if !bytes.Equal(got[s], slots2[s]) {
					t.Errorf("Case 2 replica %d slot %d got %q, want %q", idx, s, got[s], slots2[s])
				}
			}
		}(i)
	}
	wg.Wait()

	// 3. Historical slot equivocation by Byzantine dealer 3 -> all honest nodes agree on ⊥!
	net.SetOffline(3, false)
	tr3 := net.TransportFor(3, cryptoSuite[3])
	sendLazy := func(dst int64, slot int, val []byte, fakeRoot []byte) {
		shards, _ := ecrbc.ErasureEncoding(val, f+1, n)
		root, _ := cryptolib.BuildMerkleTree(shards)
		if len(fakeRoot) == sha256.Size {
			root = fakeRoot
		}
		sig := cryptoSuite[3].ECDSA().Sign(ecdsa.FormatAPIDMsg(lazySigDomain, 3, slot, root))
		m := message.APIDMessage{
			Mtype:  message.APID_LAZY_SEND,
			Epoch:  slot,
			Source: 3,
			Dealer: 3,
			Digest: root,
			Value:  val,
			Sig:    sig,
		}
		raw, _ := m.Serialize()
		tr3.SendTo(dst, message.ECRBC, raw)
	}
	sendLazy(0, 1, []byte("byz-lazy-slot1-A"), nil)
	sendLazy(1, 1, []byte("byz-lazy-slot1-A"), nil)
	sendLazy(2, 1, []byte("byz-lazy-slot1-B"), nil)
	for dst := int64(0); dst < 3; dst++ {
		sendLazy(dst, 2, []byte("byz-lazy-slot2-common"), nil)
	}
	time.Sleep(20 * time.Millisecond)
	net.SetOffline(3, true)

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, isBot, err := nodes[idx].lazy.RecoverBundle(ctx, 30, 3, 1, 2, 30*n+3)
			if err != nil || !isBot {
				t.Errorf("Case 3 replica %d expected ⊥ on equivocation, got isBot=%v, err=%v", idx, isBot, err)
			}
		}(i)
	}
	wg.Wait()

	// 4. Tricky equivocation via conflicting FORWARD-SHARD when honest nodes 1,2 missed SEND and node 0 received vA!
	net.SetOffline(3, false)
	sendLazy(0, 5, []byte("tricky-lazy-val-A"), nil)
	time.Sleep(15 * time.Millisecond)
	// Byzantine node 3 pre-sends valid FORWARD-SHARD for conflicting vB to honest nodes 1 and 2 before crashing!
	shardsB, _ := ecrbc.ErasureEncoding([]byte("tricky-lazy-val-B"), f+1, n)
	rootB, proofsB := cryptolib.BuildMerkleTree(shardsB)
	sigB := cryptoSuite[3].ECDSA().Sign(ecdsa.FormatAPIDMsg(lazySigDomain, 3, 5, rootB))
	for _, dst := range []int64{1, 2} {
		fwdB := message.APIDMessage{
			Mtype:     message.APID_LAZY_FWD_SHARD,
			Instance:  40,
			Source:    3,
			Dealer:    3,
			StartSlot: 5,
			EndSlot:   5,
			Slots: []message.APIDForwardSlot{{
				Root:     rootB,
				Branch:   proofsB[int(dst)],
				Fragment: shardsB[int(dst)],
				Sig:      sigB,
			}},
		}
		rawFwdB, _ := fwdB.Serialize()
		tr3.SendTo(dst, message.ECRBC, rawFwdB)
	}
	time.Sleep(15 * time.Millisecond)
	net.SetOffline(3, true)

	botFlags := make([]bool, 3)
	outVals := make([][]byte, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			got, isBot, err := nodes[idx].lazy.RecoverBundle(ctx, 40, 3, 5, 5, 40*n+3)
			if err != nil {
				t.Errorf("Case 4 replica %d failed: %v", idx, err)
				return
			}
			botFlags[idx] = isBot
			if !isBot && len(got) > 0 {
				outVals[idx] = got[0]
			}
		}(i)
	}
	wg.Wait()
	for i := 1; i < 3; i++ {
		if botFlags[i] != botFlags[0] || !bytes.Equal(outVals[i], outVals[0]) {
			t.Fatalf("Case 4 agreement violated between replica 0 and %d", i)
		}
	}

	// 5. Malicious dealer fake-root attack (signed root != MerkleRoot(encode(val))): honest nodes detect mismatch and agree on ⊥!
	net.SetOffline(3, false)
	fakeRoot := sha256.Sum256([]byte("forged-non-codeword-merkle-root"))
	for dst := int64(0); dst < 3; dst++ {
		sendLazy(dst, 6, []byte("payload-whose-codeword-does-not-match"), fakeRoot[:])
	}
	time.Sleep(15 * time.Millisecond)
	net.SetOffline(3, true)

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, isBot, err := nodes[idx].lazy.RecoverBundle(ctx, 50, 3, 6, 6, 50*n+3)
			if err != nil || !isBot {
				t.Errorf("Case 5 fake-root attack: replica %d expected ⊥, got isBot=%v, err=%v", idx, isBot, err)
			}
		}(i)
	}
	wg.Wait()
}
