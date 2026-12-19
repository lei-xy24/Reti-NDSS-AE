package ra

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"runtime"
	"sync"
	"sync/atomic"
)

// ComputeBundleHash computes a canonical 32-byte commitment over one or more Merkle roots.
// When len(roots) == 1, it returns a copy of roots[0] directly (exact Figure 5 single-block CT-RA).
func ComputeBundleHash(roots [][]byte) []byte {
	if len(roots) == 0 {
		return nil
	}
	if len(roots) == 1 {
		cp := make([]byte, len(roots[0]))
		copy(cp, roots[0])
		return cp
	}
	h := sha256.New()
	h.Write([]byte("RETI-CT-RA-BUNDLE-V1:"))
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], uint32(len(roots)))
	h.Write(cnt[:])
	for _, r := range roots {
		h.Write(r)
	}
	return h.Sum(nil)
}

type ctBundleState struct {
	roots        [][]byte
	shardsBySlot [][][]byte // [slotIdx][replicaIdx] -> shard
	echoCount    int
	decoded      [][]byte
	codewordOK   bool
	checkingFull bool
	checkedFull  bool
	deciding     bool
}

type ctInstance struct {
	mu           sync.Mutex
	proposed     bool
	readySent    bool
	decided      bool
	decidedVals  [][]byte
	done         chan struct{}
	echoSenders  map[int64]string
	bundles      map[string]*ctBundleState
	readySenders map[int64]string
	readyCounts  map[string]int
	readyQuorum  string
}

func newCTInstance() *ctInstance {
	return &ctInstance{
		done:         make(chan struct{}),
		echoSenders:  make(map[int64]string),
		bundles:      make(map[string]*ctBundleState),
		readySenders: make(map[int64]string),
		readyCounts:  make(map[string]int),
	}
}

// CTEngine implements communication-efficient Byzantine Reliable Agreement adapted from CT RBC (Reti Fig. 5).
// Supports both single-slot proposals (len(slots) == 1, Fig. 5 & Fig. 6) and multi-slot chain bundles (len(slots) >= 1, Fig. 8 Way A).
type CTEngine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	proto     message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	mu                sync.Mutex
	minActiveInstance int
	instances         map[int]*ctInstance
	onDecide          func(instanceID int, vals [][]byte)
}

func NewCTEngine(
	nodeID int64,
	n int,
	proto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *CTEngine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	return &CTEngine{
		nodeID:    nodeID,
		n:         n,
		q:         quorum.NewParams(n),
		proto:     proto,
		crypto:    crypto,
		transport: transport,
		log:       log,
		instances: make(map[int]*ctInstance),
	}
}

// SetDecideHandler registers an event-driven callback invoked once per instance when r-decide fires.
func (e *CTEngine) SetDecideHandler(fn func(instanceID int, vals [][]byte)) {
	e.mu.Lock()
	e.onDecide = fn
	e.mu.Unlock()
}

func (e *CTEngine) decideCallback() func(int, [][]byte) {
	e.mu.Lock()
	fn := e.onDecide
	e.mu.Unlock()
	return fn
}

func (e *CTEngine) getOrCreate(instanceID int) (*ctInstance, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.minActiveInstance > 0 && instanceID < e.minActiveInstance {
		return nil, false
	}
	inst, ok := e.instances[instanceID]
	if !ok {
		inst = newCTInstance()
		e.instances[instanceID] = inst
	}
	return inst, true
}

func (e *CTEngine) broadcastMsg(msg message.RAMessage) {
	raw, err := msg.Serialize()
	if err != nil {
		return
	}
	e.transport.Broadcast(e.proto, raw)
}

func cloneBytes2D(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i := range in {
		if in[i] != nil {
			cp := make([]byte, len(in[i]))
			copy(cp, in[i])
			out[i] = cp
		}
	}
	return out
}

// shareImmutableBytes2D clones only the outer slice headers while capping each inner slice's
// capacity to its length (b[:len(b):len(b)]), safely sharing immutable verified slot payloads
// across goroutines without multi-megabyte heap allocations or memcpy.
func shareImmutableBytes2D(in [][]byte) [][]byte {
	if in == nil {
		return nil
	}
	out := make([][]byte, len(in))
	for i, b := range in {
		if b != nil {
			out[i] = b[:len(b):len(b)]
		}
	}
	return out
}

// ProposeSingle is a convenience wrapper for single-slot CT-RA r-propose(h || b_i || d_i) (Reti Fig. 5).
func (e *CTEngine) ProposeSingle(instanceID int, root []byte, branch [][]byte, fragment []byte) {
	e.ProposeSlots(instanceID, []message.RASlotFragment{{
		Root:     root,
		Branch:   branch,
		Fragment: fragment,
	}})
}

// ProposeSlots executes r-propose for 1 or more Merkle-committed erasure-coded fragments at most once.
func (e *CTEngine) ProposeSlots(instanceID int, slots []message.RASlotFragment) {
	if instanceID < 0 || len(slots) == 0 {
		return
	}
	roots := make([][]byte, len(slots))
	clonedSlots := make([]message.RASlotFragment, len(slots))
	for idx, sl := range slots {
		if len(sl.Root) != sha256.Size || len(sl.Fragment) == 0 {
			return
		}
		if !cryptolib.VerifyMerkleProof(sl.Root, int(e.nodeID), e.n, sl.Fragment, sl.Branch) {
			return
		}
		rCopy := make([]byte, len(sl.Root))
		copy(rCopy, sl.Root)
		fCopy := make([]byte, len(sl.Fragment))
		copy(fCopy, sl.Fragment)
		roots[idx] = rCopy
		clonedSlots[idx] = message.RASlotFragment{
			Root:     rCopy,
			Branch:   cloneBytes2D(sl.Branch),
			Fragment: fCopy,
		}
	}

	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return
	}
	inst.mu.Lock()
	if inst.proposed || inst.decided {
		inst.mu.Unlock()
		return
	}
	inst.proposed = true
	inst.mu.Unlock()

	bundleHash := ComputeBundleHash(roots)
	e.broadcastMsg(message.RAMessage{
		Mtype:    message.RA_CT_ECHO,
		Instance: instanceID,
		Source:   e.nodeID,
		Hash:     bundleHash,
		Slots:    clonedSlots,
	})
}

func (e *CTEngine) snapshotShardsLocked(bs *ctBundleState) ([][]byte, [][][]byte) {
	roots := cloneBytes2D(bs.roots)
	shards := make([][][]byte, len(bs.shardsBySlot))
	for i := range bs.shardsBySlot {
		row := make([][]byte, len(bs.shardsBySlot[i]))
		copy(row, bs.shardsBySlot[i])
		shards[i] = row
	}
	return roots, shards
}

func (e *CTEngine) decodeSnapshotParallel(roots [][]byte, shardsBySlot [][][]byte, verifyFullCodeword bool) ([][]byte, bool) {
	m := len(roots)
	k := e.q.SQuorumSize()
	numN := e.n
	decoded := make([][]byte, m)

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > m {
		workers = m
	}

	var failed atomic.Bool
	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if failed.Load() {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= m {
					return
				}
				fullShards, payload, ok := ecrbc.DecodeData(shardsBySlot[idx], k, numN)
				if !ok {
					failed.Store(true)
					return
				}
				if verifyFullCodeword {
					reRoot, _ := cryptolib.BuildMerkleTree(fullShards)
					if !bytes.Equal(reRoot, roots[idx]) {
						failed.Store(true)
						return
					}
				}
				decoded[idx] = payload
			}
		}()
	}
	wg.Wait()
	if failed.Load() {
		return nil, false
	}
	return decoded, true
}

func (e *CTEngine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeRAMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Instance < 0 || msg.Source < 0 || int(msg.Source) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid CT-RA MAC from node %d", msg.Source))
		return
	}
	if msg.Mtype != message.RA_CT_ECHO && msg.Mtype != message.RA_CT_READY {
		return
	}

	inst, active := e.getOrCreate(msg.Instance)
	if !active {
		return
	}

	var sendReady bool
	var readyHash []byte
	var newlyDecided bool
	var decidedVals [][]byte

	switch msg.Mtype {
	case message.RA_CT_ECHO:
		if len(msg.Slots) == 0 || len(msg.Slots) > message.MaxRetiBundleSlots {
			return
		}
		roots := make([][]byte, len(msg.Slots))
		for idx, sl := range msg.Slots {
			if len(sl.Root) != sha256.Size || len(sl.Fragment) == 0 {
				return
			}
			if !cryptolib.VerifyMerkleProof(sl.Root, int(msg.Source), e.n, sl.Fragment, sl.Branch) {
				e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[CT-RA Security] invalid Merkle proof in ECHO from node %d", msg.Source))
				return
			}
			rCopy := make([]byte, sha256.Size)
			copy(rCopy, sl.Root)
			roots[idx] = rCopy
		}
		bundleHash := ComputeBundleHash(roots)
		if len(msg.Hash) > 0 && !bytes.Equal(msg.Hash, bundleHash) {
			return
		}
		bKey := string(bundleHash)

		inst.mu.Lock()
		if inst.decided {
			inst.mu.Unlock()
			return
		}
		if _, dup := inst.echoSenders[msg.Source]; dup {
			inst.mu.Unlock()
			return
		}
		inst.echoSenders[msg.Source] = bKey
		bs, exists := inst.bundles[bKey]
		if !exists {
			shards := make([][][]byte, len(roots))
			for i := range shards {
				shards[i] = make([][]byte, e.n)
			}
			bs = &ctBundleState{
				roots:        roots,
				shardsBySlot: shards,
			}
			inst.bundles[bKey] = bs
		}
		if len(bs.roots) != len(msg.Slots) {
			inst.mu.Unlock()
			return
		}
		for idx, sl := range msg.Slots {
			fCopy := make([]byte, len(sl.Fragment))
			copy(fCopy, sl.Fragment)
			bs.shardsBySlot[idx][int(msg.Source)] = fCopy
		}
		bs.echoCount++

		var needFullDecode bool
		var needFastDecode bool
		var rootsSnap [][]byte
		var shardsSnap [][][]byte

		// Reti Fig. 5 lines 75-81: upon n - f valid ECHO for the same h, decode, re-encode, check h == h', send READY(h).
		if bs.echoCount >= e.q.QuorumSize() && !inst.readySent && !bs.checkedFull && !bs.checkingFull {
			if len(bs.decoded) == len(bs.roots) && bs.codewordOK {
				bs.checkedFull = true
				inst.readySent = true
				sendReady = true
				readyHash = bundleHash
			} else {
				bs.checkingFull = true
				needFullDecode = true
				rootsSnap, shardsSnap = e.snapshotShardsLocked(bs)
			}
		}

		// Reti Fig. 5 lines 85-88: if n - f READY(h) already arrived earlier, decide once >= f + 1 valid ECHO(h) are available.
		if !inst.decided && inst.readyQuorum == bKey && bs.echoCount >= e.q.SQuorumSize() && !bs.deciding {
			if len(bs.decoded) == len(bs.roots) {
				inst.decided = true
				shared := shareImmutableBytes2D(bs.decoded)
				inst.decidedVals = shared
				decidedVals = shared
				newlyDecided = true
				close(inst.done)
			} else if !needFullDecode {
				bs.deciding = true
				needFastDecode = true
				rootsSnap, shardsSnap = e.snapshotShardsLocked(bs)
			}
		}
		inst.mu.Unlock()

		// Execute multi-core Reed-Solomon decoding OUTSIDE inst.mu so concurrent ECHO/READY arrivals never block!
		if needFullDecode || needFastDecode {
			vals, ok := e.decodeSnapshotParallel(rootsSnap, shardsSnap, needFullDecode)
			inst.mu.Lock()
			if needFullDecode {
				bs.checkingFull = false
				bs.checkedFull = true
				if ok {
					bs.decoded = shareImmutableBytes2D(vals)
					bs.codewordOK = true
					if !inst.readySent && !inst.decided {
						inst.readySent = true
						sendReady = true
						readyHash = bundleHash
					}
				}
			}
			if needFastDecode {
				bs.deciding = false
				if ok && len(bs.decoded) == 0 {
					bs.decoded = shareImmutableBytes2D(vals)
				}
			}
			if !inst.decided && inst.readyQuorum == bKey && len(bs.decoded) == len(bs.roots) {
				inst.decided = true
				shared := shareImmutableBytes2D(bs.decoded)
				inst.decidedVals = shared
				decidedVals = shared
				newlyDecided = true
				close(inst.done)
			}
			inst.mu.Unlock()
		}

	case message.RA_CT_READY:
		if len(msg.Hash) != sha256.Size {
			return
		}
		bKey := string(msg.Hash)

		inst.mu.Lock()
		if inst.decided {
			inst.mu.Unlock()
			return
		}
		if _, dup := inst.readySenders[msg.Source]; dup {
			inst.mu.Unlock()
			return
		}
		inst.readySenders[msg.Source] = bKey
		inst.readyCounts[bKey]++

		// Reti Fig. 5 lines 82-84: amplify READY(h) at f + 1 matching READY(h).
		if inst.readyCounts[bKey] >= e.q.SQuorumSize() && !inst.readySent {
			inst.readySent = true
			sendReady = true
			readyHash = make([]byte, sha256.Size)
			copy(readyHash, msg.Hash)
		}

		// Reti Fig. 5 lines 85-88: upon n - f READY(h), wait for f + 1 valid ECHO(h) and decode.
		var needReadyDecode bool
		var rootsSnap [][]byte
		var shardsSnap [][][]byte
		var targetBS *ctBundleState
		if inst.readyCounts[bKey] >= e.q.QuorumSize() {
			inst.readyQuorum = bKey
			if bs, ok := inst.bundles[bKey]; ok && bs.echoCount >= e.q.SQuorumSize() {
				if len(bs.decoded) == len(bs.roots) {
					inst.decided = true
					shared := shareImmutableBytes2D(bs.decoded)
					inst.decidedVals = shared
					decidedVals = shared
					newlyDecided = true
					close(inst.done)
				} else if !bs.deciding {
					bs.deciding = true
					needReadyDecode = true
					targetBS = bs
					rootsSnap, shardsSnap = e.snapshotShardsLocked(bs)
				}
			}
		}
		inst.mu.Unlock()

		if needReadyDecode && targetBS != nil {
			vals, ok := e.decodeSnapshotParallel(rootsSnap, shardsSnap, false)
			inst.mu.Lock()
			targetBS.deciding = false
			if ok && len(targetBS.decoded) == 0 {
				targetBS.decoded = shareImmutableBytes2D(vals)
			}
			if !inst.decided && len(targetBS.decoded) == len(targetBS.roots) {
				inst.decided = true
				shared := shareImmutableBytes2D(targetBS.decoded)
				inst.decidedVals = shared
				decidedVals = shared
				newlyDecided = true
				close(inst.done)
			}
			inst.mu.Unlock()
		}
	}

	if sendReady {
		e.broadcastMsg(message.RAMessage{
			Mtype:    message.RA_CT_READY,
			Instance: msg.Instance,
			Source:   e.nodeID,
			Hash:     readyHash,
		})
	}
	if newlyDecided {
		if fn := e.decideCallback(); fn != nil {
			fn(msg.Instance, shareImmutableBytes2D(decidedVals))
		}
	}
}

func (e *CTEngine) QueryValues(instanceID int) ([][]byte, bool) {
	e.mu.Lock()
	inst := e.instances[instanceID]
	e.mu.Unlock()
	if inst == nil {
		return nil, false
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if !inst.decided {
		return nil, false
	}
	return shareImmutableBytes2D(inst.decidedVals), true
}

func (e *CTEngine) WaitDecide(ctx context.Context, instanceID int) ([][]byte, error) {
	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return nil, fmt.Errorf("CT-RA instance %d already pruned", instanceID)
	}
	inst.mu.Lock()
	if inst.decided {
		vals := shareImmutableBytes2D(inst.decidedVals)
		inst.mu.Unlock()
		return vals, nil
	}
	done := inst.done
	inst.mu.Unlock()

	select {
	case <-done:
		vals, _ := e.QueryValues(instanceID)
		return vals, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *CTEngine) ClearInstancesBefore(minInstanceID int) {
	if minInstanceID <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if minInstanceID > e.minActiveInstance {
		e.minActiveInstance = minInstanceID
	}
	for id := range e.instances {
		if id < e.minActiveInstance {
			delete(e.instances, id)
		}
	}
}
