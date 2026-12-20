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

// ComputeFastBundleHash computes a canonical 32-byte commitment over one or more SHA-256 preimage digests d_s = SHA256(V_s).
func ComputeFastBundleHash(digests [][]byte) []byte {
	if len(digests) == 0 {
		return nil
	}
	h := sha256.New()
	h.Write([]byte("FAST-CT-RA-BUNDLE-V1:"))
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], uint32(len(digests)))
	h.Write(cnt[:])
	for _, d := range digests {
		h.Write(d)
	}
	return h.Sum(nil)
}

func packFastDigests(digests [][]byte) []byte {
	out := make([]byte, len(digests)*sha256.Size)
	for i, d := range digests {
		copy(out[i*sha256.Size:(i+1)*sha256.Size], d)
	}
	return out
}

func unpackFastDigests(packed []byte, expectedCount int) ([][]byte, bool) {
	if expectedCount <= 0 || len(packed) != expectedCount*sha256.Size {
		return nil, false
	}
	out := make([][]byte, expectedCount)
	for i := 0; i < expectedCount; i++ {
		d := make([]byte, sha256.Size)
		copy(d, packed[i*sha256.Size:(i+1)*sha256.Size])
		out[i] = d
	}
	return out, true
}

type fastSlotShardTree struct {
	shards  [][]byte // [replicaIdx] -> shard
	present []bool
	count   int
}

type fastDecodeCandidate struct {
	rootKey string
	root    []byte
	shards  [][]byte
}

type fastCTFragSend struct {
	dest  int64
	hash  []byte
	slots []message.RASlotFragment
}

type fastCTFragReq struct {
	dest int64
	hash []byte
}

type fastCTActions struct {
	sendEchoFull     bool
	echoFullHash     []byte
	echoFullSlots    []message.RASlotFragment
	sendReady        bool
	readyHash        []byte
	fragReqs         []fastCTFragReq
	fragResps        []fastCTFragSend
	newlyDecided     bool
	decidedVals      [][]byte
	needDecode       bool
	decodeDigests    [][]byte
	decodeExisting   [][]byte
	decodeCandidates [][]fastDecodeCandidate
	needBuildMySlots bool
	buildValsSnap    [][]byte
	targetBS         *fastCTBundleState
	targetHash       []byte
	targetKey        string
}

type fastCTBundleState struct {
	digests         [][]byte
	sigs            [][]byte
	hasFull         bool
	decoded         [][]byte
	slotDecoded     [][]byte
	slotTrees       []map[string]*fastSlotShardTree // [slotIdx][ecRootKey] -> collected leaves
	badRoots        []map[string]bool               // [slotIdx][ecRootKey] -> failed RS/SHA256 check
	decoding        bool
	buildingMySlots bool
	myVerifiedSlots []message.RASlotFragment

	echoFullCount   int
	echoFullPeers   map[int64]struct{}
	fragQueried     map[int64]struct{}
	pullingFrags    bool
	pendingFragReqs map[int64]struct{}
	servedFragReqs  map[int64]struct{}
	fragRespSenders map[int64]struct{}
	echoFragCounts  map[int64]int
}

type fastCTInstance struct {
	mu               sync.Mutex
	echoFullSent     bool
	canPullFrags     bool
	readySent        bool
	decided          bool
	decidedVals      [][]byte
	done             chan struct{}
	echoFullSenders  map[int64]string
	bundles          map[string]*fastCTBundleState
	readySenders     map[int64]string
	readyCounts      map[string]int
	readyQuorum      string
	earlyFragReqPeer map[int64]int
	earlyFragReqs    map[string]map[int64]struct{}
}

func newFastCTInstance() *fastCTInstance {
	return &fastCTInstance{
		done:             make(chan struct{}),
		echoFullSenders:  make(map[int64]string),
		bundles:          make(map[string]*fastCTBundleState),
		readySenders:     make(map[int64]string),
		readyCounts:      make(map[string]int),
		earlyFragReqPeer: make(map[int64]int),
		earlyFragReqs:    make(map[string]map[int64]struct{}),
	}
}

func (inst *fastCTInstance) getOrCreateBundleLocked(bKey string, digests [][]byte) *fastCTBundleState {
	bs, exists := inst.bundles[bKey]
	if !exists {
		m := len(digests)
		trees := make([]map[string]*fastSlotShardTree, m)
		bad := make([]map[string]bool, m)
		for i := 0; i < m; i++ {
			trees[i] = make(map[string]*fastSlotShardTree)
			bad[i] = make(map[string]bool)
		}
		pending := make(map[int64]struct{})
		if early, ok := inst.earlyFragReqs[bKey]; ok {
			for p := range early {
				pending[p] = struct{}{}
			}
			delete(inst.earlyFragReqs, bKey)
		}
		bs = &fastCTBundleState{
			digests:         cloneBytes2D(digests),
			slotDecoded:     make([][]byte, m),
			slotTrees:       trees,
			badRoots:        bad,
			echoFullPeers:   make(map[int64]struct{}),
			fragQueried:     make(map[int64]struct{}),
			pendingFragReqs: pending,
			servedFragReqs:  make(map[int64]struct{}),
			fragRespSenders: make(map[int64]struct{}),
			echoFragCounts:  make(map[int64]int),
		}
		inst.bundles[bKey] = bs
	}
	return bs
}

// FastCTEngine implements Zero-RS Optimistic Reliable Agreement for Reti-BFT-Fast (consensus = 28):
//   - Fast path: commits directly to d_s = SHA256(V_s) via header-only RA_FAST_ECHO_FULL -> RA_FAST_READY
//     with 0 Reed-Solomon encodings, 0 Merkle trees, and 0 shard bytes on the wire.
//   - Slow path: lazily RS-encodes on demand only when a peer misses SEND, reconstructing V_s from f+1
//     Merkle-verified fragments and verifying SHA256(V'_s) == d_s before voting or deciding.
type FastCTEngine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	dataProto message.ProtocolType
	ctrlProto message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	mu                sync.Mutex
	minActiveInstance int
	instances         map[int]*fastCTInstance
	onDecide          func(instanceID int, vals [][]byte)
	onEchoSigs        func(instanceID int, digests [][]byte, sigs [][]byte)
	bundleValidator   func(vals [][]byte) bool
}

func NewFastCTEngine(
	nodeID int64,
	n int,
	dataProto message.ProtocolType,
	ctrlProto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *FastCTEngine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	if ctrlProto == 0 {
		ctrlProto = dataProto
	}
	return &FastCTEngine{
		nodeID:    nodeID,
		n:         n,
		q:         quorum.NewParams(n),
		dataProto: dataProto,
		ctrlProto: ctrlProto,
		crypto:    crypto,
		transport: transport,
		log:       log,
		instances: make(map[int]*fastCTInstance),
	}
}

func (e *FastCTEngine) SetDecideHandler(fn func(instanceID int, vals [][]byte)) {
	e.mu.Lock()
	e.onDecide = fn
	e.mu.Unlock()
}

func (e *FastCTEngine) SetEchoSigObserver(fn func(instanceID int, digests [][]byte, sigs [][]byte)) {
	e.mu.Lock()
	e.onEchoSigs = fn
	e.mu.Unlock()
}

func (e *FastCTEngine) SetBundleValidator(fn func(vals [][]byte) bool) {
	e.mu.Lock()
	e.bundleValidator = fn
	e.mu.Unlock()
}

func (e *FastCTEngine) decideCallback() func(int, [][]byte) {
	e.mu.Lock()
	fn := e.onDecide
	e.mu.Unlock()
	return fn
}

func (e *FastCTEngine) echoSigCallback() func(int, [][]byte, [][]byte) {
	e.mu.Lock()
	fn := e.onEchoSigs
	e.mu.Unlock()
	return fn
}

func (e *FastCTEngine) validatorCallback() func([][]byte) bool {
	e.mu.Lock()
	fn := e.bundleValidator
	e.mu.Unlock()
	return fn
}

func (e *FastCTEngine) getOrCreate(instanceID int) (*fastCTInstance, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.minActiveInstance > 0 && instanceID < e.minActiveInstance {
		return nil, false
	}
	inst, ok := e.instances[instanceID]
	if !ok {
		inst = newFastCTInstance()
		e.instances[instanceID] = inst
	}
	return inst, true
}

func (e *FastCTEngine) broadcastOn(proto message.ProtocolType, msg message.RAMessage) {
	raw, err := msg.Serialize()
	if err != nil {
		return
	}
	e.transport.Broadcast(proto, raw)
}

func (e *FastCTEngine) unicastOn(dest int64, proto message.ProtocolType, msg message.RAMessage) {
	raw, err := msg.Serialize()
	if err != nil {
		return
	}
	e.transport.SendTo(dest, proto, raw)
}

func buildFastEchoFullSlots(digests [][]byte, sigs [][]byte) []message.RASlotFragment {
	m := len(digests)
	hdrSlots := make([]message.RASlotFragment, m)
	for idx := 0; idx < m; idx++ {
		dCopy := make([]byte, sha256.Size)
		copy(dCopy, digests[idx])
		var sCopy []byte
		if idx < len(sigs) && len(sigs[idx]) > 0 {
			sCopy = make([]byte, len(sigs[idx]))
			copy(sCopy, sigs[idx])
		}
		hdrSlots[idx] = message.RASlotFragment{
			Root: dCopy,
			Sig:  sCopy,
		}
	}
	return hdrSlots
}

func (e *FastCTEngine) scheduleSelfEchoFullLocked(
	inst *fastCTInstance,
	bKey string,
	bundleHash []byte,
	bs *fastCTBundleState,
	act *fastCTActions,
) {
	if inst.echoFullSent || !bs.hasFull {
		return
	}
	inst.echoFullSent = true
	hCopy := make([]byte, len(bundleHash))
	copy(hCopy, bundleHash)
	act.sendEchoFull = true
	act.echoFullHash = hCopy
	act.echoFullSlots = buildFastEchoFullSlots(bs.digests, bs.sigs)

	if _, dup := inst.echoFullSenders[e.nodeID]; !dup {
		inst.echoFullSenders[e.nodeID] = bKey
		bs.echoFullPeers[e.nodeID] = struct{}{}
		bs.echoFullCount++
	}
}

func (e *FastCTEngine) markReadySentLocked(
	inst *fastCTInstance,
	bKey string,
	bundleHash []byte,
	act *fastCTActions,
) {
	if inst.readySent {
		return
	}
	inst.readySent = true
	hCopy := make([]byte, len(bundleHash))
	copy(hCopy, bundleHash)
	act.sendReady = true
	act.readyHash = hCopy

	if _, dup := inst.readySenders[e.nodeID]; !dup {
		inst.readySenders[e.nodeID] = bKey
		inst.readyCounts[bKey]++
		if inst.readyCounts[bKey] >= e.q.QuorumSize() {
			inst.readyQuorum = bKey
		}
	}
}

func (e *FastCTEngine) flushPendingFragReqsLocked(
	bs *fastCTBundleState,
	bKey string,
	bundleHash []byte,
	act *fastCTActions,
) {
	if len(bs.pendingFragReqs) == 0 {
		return
	}
	if len(bs.myVerifiedSlots) > 0 {
		hCopy := make([]byte, len(bundleHash))
		copy(hCopy, bundleHash)
		slotsSnap := cloneRASlotsNoSig(bs.myVerifiedSlots)
		for dest := range bs.pendingFragReqs {
			if _, served := bs.servedFragReqs[dest]; !served {
				bs.servedFragReqs[dest] = struct{}{}
				act.fragResps = append(act.fragResps, fastCTFragSend{
					dest:  dest,
					hash:  hCopy,
					slots: slotsSnap,
				})
			}
		}
		bs.pendingFragReqs = make(map[int64]struct{})
		return
	}
	if bs.hasFull && len(bs.decoded) == len(bs.digests) && !bs.buildingMySlots && !act.needBuildMySlots {
		bs.buildingMySlots = true
		act.needBuildMySlots = true
		act.buildValsSnap = shareImmutableBytes2D(bs.decoded)
		act.targetBS = bs
		act.targetKey = bKey
		act.targetHash = make([]byte, len(bundleHash))
		copy(act.targetHash, bundleHash)
	}
}

func (e *FastCTEngine) queueMissingFragPullsLocked(
	bs *fastCTBundleState,
	bundleHash []byte,
	act *fastCTActions,
) {
	if bs.hasFull {
		return
	}
	bs.pullingFrags = true
	hCopy := make([]byte, len(bundleHash))
	copy(hCopy, bundleHash)
	for peer := range bs.echoFullPeers {
		if peer == e.nodeID {
			continue
		}
		if _, asked := bs.fragQueried[peer]; !asked {
			bs.fragQueried[peer] = struct{}{}
			act.fragReqs = append(act.fragReqs, fastCTFragReq{
				dest: peer,
				hash: hCopy,
			})
		}
	}
}

func (e *FastCTEngine) prepareSlotDecodeLocked(
	bs *fastCTBundleState,
	bKey string,
	bundleHash []byte,
	act *fastCTActions,
) {
	if bs.hasFull || bs.decoding || act.needDecode {
		return
	}
	m := len(bs.digests)
	sq := e.q.SQuorumSize()
	for idx := 0; idx < m; idx++ {
		if bs.slotDecoded[idx] != nil {
			continue
		}
		hasCandidate := false
		for rKey, tree := range bs.slotTrees[idx] {
			if !bs.badRoots[idx][rKey] && tree.count >= sq {
				hasCandidate = true
				break
			}
		}
		if !hasCandidate {
			return
		}
	}

	existing := make([][]byte, m)
	candidates := make([][]fastDecodeCandidate, m)
	for idx := 0; idx < m; idx++ {
		if bs.slotDecoded[idx] != nil {
			b := bs.slotDecoded[idx]
			existing[idx] = b[:len(b):len(b)]
			continue
		}
		for rKey, tree := range bs.slotTrees[idx] {
			if bs.badRoots[idx][rKey] || tree.count < sq {
				continue
			}
			row := make([][]byte, len(tree.shards))
			copy(row, tree.shards)
			candidates[idx] = append(candidates[idx], fastDecodeCandidate{
				rootKey: rKey,
				root:    []byte(rKey),
				shards:  row,
			})
		}
	}

	bs.decoding = true
	act.needDecode = true
	act.decodeDigests = cloneBytes2D(bs.digests)
	act.decodeExisting = existing
	act.decodeCandidates = candidates
	act.targetBS = bs
	act.targetKey = bKey
	act.targetHash = make([]byte, len(bundleHash))
	copy(act.targetHash, bundleHash)
}

func (e *FastCTEngine) advanceBundleProgressLocked(
	inst *fastCTInstance,
	bKey string,
	bundleHash []byte,
	bs *fastCTBundleState,
	act *fastCTActions,
) {
	if inst.decided {
		return
	}

	if !bs.hasFull {
		e.prepareSlotDecodeLocked(bs, bKey, bundleHash, act)
	}

	// Rule 1: upon n - f valid RA_FAST_ECHO_FULL for H_bundle.
	if bs.echoFullCount >= e.q.QuorumSize() && !inst.readySent {
		if bs.hasFull {
			e.markReadySentLocked(inst, bKey, bundleHash, act)
		} else if inst.canPullFrags {
			e.queueMissingFragPullsLocked(bs, bundleHash, act)
		}
	}

	// Rule 2: upon n - f RA_FAST_READY for H_bundle.
	if !inst.decided && inst.readyQuorum == bKey {
		if bs.hasFull && len(bs.decoded) == len(bs.digests) {
			inst.decided = true
			shared := shareImmutableBytes2D(bs.decoded)
			inst.decidedVals = shared
			act.decidedVals = shared
			act.newlyDecided = true
			close(inst.done)
		} else if inst.canPullFrags {
			e.queueMissingFragPullsLocked(bs, bundleHash, act)
		}
	}
}

func (e *FastCTEngine) buildMySlotsParallel(vals [][]byte) ([]message.RASlotFragment, bool) {
	m := len(vals)
	if m == 0 {
		return nil, false
	}
	sq := e.q.SQuorumSize()
	numN := e.n
	selfIdx := int(e.nodeID)
	out := make([]message.RASlotFragment, m)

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
				shards, ok := ecrbc.ErasureEncoding(vals[idx], sq, numN)
				if !ok {
					failed.Store(true)
					return
				}
				ecRoot, proofs := cryptolib.BuildMerkleTree(shards)
				fragCopy := make([]byte, len(shards[selfIdx]))
				copy(fragCopy, shards[selfIdx])
				out[idx] = message.RASlotFragment{
					Root:     ecRoot,
					Branch:   proofs[selfIdx],
					Fragment: fragCopy,
				}
			}
		}()
	}
	wg.Wait()
	if failed.Load() {
		return nil, false
	}
	return out, true
}

func (e *FastCTEngine) decodeCandidatesParallel(
	digests [][]byte,
	existing [][]byte,
	candidates [][]fastDecodeCandidate,
) ([][]byte, []map[string]bool, bool) {
	m := len(digests)
	sq := e.q.SQuorumSize()
	numN := e.n
	resolved := make([][]byte, m)
	badBySlot := make([]map[string]bool, m)

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > m {
		workers = m
	}

	var nextIdx atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= m {
					return
				}
				if existing[idx] != nil {
					resolved[idx] = existing[idx]
					continue
				}
				bad := make(map[string]bool)
				for _, cand := range candidates[idx] {
					fullShards, payload, ok := ecrbc.DecodeData(cand.shards, sq, numN)
					if !ok {
						bad[cand.rootKey] = true
						continue
					}
					reRoot, _ := cryptolib.BuildMerkleTree(fullShards)
					if !bytes.Equal(reRoot, cand.root) {
						bad[cand.rootKey] = true
						continue
					}
					sum := sha256.Sum256(payload)
					if !bytes.Equal(sum[:], digests[idx]) {
						bad[cand.rootKey] = true
						continue
					}
					resolved[idx] = payload
					break
				}
				if len(bad) > 0 {
					badBySlot[idx] = bad
				}
			}
		}()
	}
	wg.Wait()

	allOK := true
	for idx := 0; idx < m; idx++ {
		if resolved[idx] == nil {
			allOK = false
			break
		}
	}
	if allOK {
		if validator := e.validatorCallback(); validator != nil && !validator(resolved) {
			allOK = false
		}
	}
	return resolved, badBySlot, allOK
}

func mergeFastCTActions(dst *fastCTActions, src fastCTActions) {
	if src.sendEchoFull && !dst.sendEchoFull {
		dst.sendEchoFull = true
		dst.echoFullHash = src.echoFullHash
		dst.echoFullSlots = src.echoFullSlots
	}
	if src.sendReady && !dst.sendReady {
		dst.sendReady = true
		dst.readyHash = src.readyHash
	}
	if len(src.fragReqs) > 0 {
		dst.fragReqs = append(dst.fragReqs, src.fragReqs...)
	}
	if len(src.fragResps) > 0 {
		dst.fragResps = append(dst.fragResps, src.fragResps...)
	}
	if src.newlyDecided && !dst.newlyDecided {
		dst.newlyDecided = true
		dst.decidedVals = src.decidedVals
	}
	if src.needBuildMySlots && !dst.needBuildMySlots {
		dst.needBuildMySlots = true
		dst.buildValsSnap = src.buildValsSnap
		dst.targetBS = src.targetBS
		dst.targetHash = src.targetHash
		dst.targetKey = src.targetKey
	}
}

func (e *FastCTEngine) finishWorkAndDispatch(instanceID int, inst *fastCTInstance, act fastCTActions) {
	if act.needDecode && act.targetBS != nil {
		resolved, badBySlot, allOK := e.decodeCandidatesParallel(act.decodeDigests, act.decodeExisting, act.decodeCandidates)
		var post fastCTActions
		inst.mu.Lock()
		bs := act.targetBS
		bs.decoding = false
		for idx := range badBySlot {
			for rKey := range badBySlot[idx] {
				bs.badRoots[idx][rKey] = true
			}
		}
		for idx := range resolved {
			if resolved[idx] != nil && bs.slotDecoded[idx] == nil {
				b := resolved[idx]
				bs.slotDecoded[idx] = b[:len(b):len(b)]
			}
		}
		if allOK && !bs.hasFull {
			bs.decoded = shareImmutableBytes2D(resolved)
			bs.hasFull = true
			e.scheduleSelfEchoFullLocked(inst, act.targetKey, act.targetHash, bs, &post)
			e.flushPendingFragReqsLocked(bs, act.targetKey, act.targetHash, &post)
		}
		e.advanceBundleProgressLocked(inst, act.targetKey, act.targetHash, bs, &post)
		inst.mu.Unlock()

		mergeFastCTActions(&act, post)
		// If new shards arrived while bs.decoding was true, run one follow-up pass cleanly.
		if post.needDecode {
			act.needDecode = false
			e.finishWorkAndDispatch(instanceID, inst, post)
		}
	}

	if act.needBuildMySlots && act.targetBS != nil {
		mySlots, ok := e.buildMySlotsParallel(act.buildValsSnap)
		var post fastCTActions
		inst.mu.Lock()
		bs := act.targetBS
		bs.buildingMySlots = false
		if ok && len(bs.myVerifiedSlots) == 0 && len(mySlots) == len(bs.digests) {
			bs.myVerifiedSlots = cloneRASlotsNoSig(mySlots)
		}
		if len(bs.myVerifiedSlots) > 0 {
			e.flushPendingFragReqsLocked(bs, act.targetKey, act.targetHash, &post)
		}
		inst.mu.Unlock()
		mergeFastCTActions(&act, post)
	}

	if act.sendEchoFull {
		e.broadcastOn(e.ctrlProto, message.RAMessage{
			Mtype:    message.RA_FAST_ECHO_FULL,
			Instance: instanceID,
			Source:   e.nodeID,
			Hash:     act.echoFullHash,
			Slots:    act.echoFullSlots,
		})
	}
	for _, rq := range act.fragReqs {
		e.unicastOn(rq.dest, e.ctrlProto, message.RAMessage{
			Mtype:    message.RA_FAST_FRAG_REQ,
			Instance: instanceID,
			Source:   e.nodeID,
			Hash:     rq.hash,
		})
	}
	for _, rp := range act.fragResps {
		e.unicastOn(rp.dest, e.dataProto, message.RAMessage{
			Mtype:    message.RA_FAST_FRAG_RESP,
			Instance: instanceID,
			Source:   e.nodeID,
			Hash:     rp.hash,
			Slots:    rp.slots,
		})
	}
	if act.sendReady {
		e.broadcastOn(e.ctrlProto, message.RAMessage{
			Mtype:    message.RA_FAST_READY,
			Instance: instanceID,
			Source:   e.nodeID,
			Hash:     act.readyHash,
		})
	}
	if act.newlyDecided {
		if fn := e.decideCallback(); fn != nil {
			fn(instanceID, shareImmutableBytes2D(act.decidedVals))
		}
	}
}

// ProposeFull executes Zero-RS Optimistic RA r-propose when this replica already holds SHA256-verified full values:
// it broadcasts header-only RA_FAST_ECHO_FULL on ctrlProto without performing any Reed-Solomon encoding or Merkle tree build.
func (e *FastCTEngine) ProposeFull(
	instanceID int,
	digests [][]byte,
	sigs [][]byte,
	fullVals [][]byte,
) {
	e.upgradeLocalFull(instanceID, digests, sigs, fullVals, true)
}

// UpgradeLocalFull supplies full preimages to instanceID, verifying SHA256(fullVals[i]) == digests[i].
func (e *FastCTEngine) UpgradeLocalFull(
	instanceID int,
	digests [][]byte,
	sigs [][]byte,
	fullVals [][]byte,
) {
	e.upgradeLocalFull(instanceID, digests, sigs, fullVals, true)
}

// UpgradeLocalFullVerified supplies immutable preimages whose SHA-256 digests were already verified
// on APID_FAST_SEND reception, avoiding redundant multi-megabyte SHA-256 re-hashing and deep copies.
func (e *FastCTEngine) UpgradeLocalFullVerified(
	instanceID int,
	digests [][]byte,
	sigs [][]byte,
	fullVals [][]byte,
) {
	e.upgradeLocalFull(instanceID, digests, sigs, fullVals, false)
}

func (e *FastCTEngine) upgradeLocalFull(
	instanceID int,
	digests [][]byte,
	sigs [][]byte,
	fullVals [][]byte,
	verifyHash bool,
) {
	m := len(digests)
	if instanceID < 0 || m == 0 || len(fullVals) != m {
		return
	}
	cleanDigests := make([][]byte, m)
	cleanSigs := make([][]byte, m)
	for idx := 0; idx < m; idx++ {
		if len(digests[idx]) != sha256.Size {
			return
		}
		if verifyHash {
			sum := sha256.Sum256(fullVals[idx])
			if !bytes.Equal(sum[:], digests[idx]) {
				return
			}
		}
		d := digests[idx]
		cleanDigests[idx] = d[:len(d):len(d)]
		if idx < len(sigs) && len(sigs[idx]) > 0 {
			s := sigs[idx]
			cleanSigs[idx] = s[:len(s):len(s)]
		}
	}

	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return
	}
	bundleHash := ComputeFastBundleHash(cleanDigests)
	bKey := string(bundleHash)

	var act fastCTActions
	inst.mu.Lock()
	bs := inst.getOrCreateBundleLocked(bKey, cleanDigests)
	if len(bs.digests) == m {
		if len(bs.sigs) == 0 {
			bs.sigs = cleanSigs
		}
		if !bs.hasFull {
			bs.decoded = shareImmutableBytes2D(fullVals)
			bs.hasFull = true
		}
		e.scheduleSelfEchoFullLocked(inst, bKey, bundleHash, bs, &act)
		e.flushPendingFragReqsLocked(bs, bKey, bundleHash, &act)
		e.advanceBundleProgressLocked(inst, bKey, bundleHash, bs, &act)
	}
	inst.mu.Unlock()

	e.finishWorkAndDispatch(instanceID, inst, act)
}

// HasEchoFullQuorum reports whether any bundle in instanceID has already accumulated at least
// n - f RA_FAST_ECHO_FULL votes (guaranteeing >= f + 1 honest full-value holders for RA_FAST_FRAG_RESP).
func (e *FastCTEngine) HasEchoFullQuorum(instanceID int) bool {
	e.mu.Lock()
	inst := e.instances[instanceID]
	e.mu.Unlock()
	if inst == nil {
		return false
	}
	quorum := e.q.QuorumSize()
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.decided || inst.readyQuorum != "" {
		return true
	}
	for _, bs := range inst.bundles {
		if bs.echoFullCount >= quorum {
			return true
		}
	}
	return false
}

// MarkNeedFragments enables on-demand RA_FAST_FRAG_REQ pulling for instanceID once a missing replica's
// grace window expires without local full values.
func (e *FastCTEngine) MarkNeedFragments(instanceID int) {
	if instanceID < 0 {
		return
	}
	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return
	}
	var act fastCTActions
	inst.mu.Lock()
	if inst.decided || inst.canPullFrags {
		inst.mu.Unlock()
		return
	}
	inst.canPullFrags = true
	for bKey, bs := range inst.bundles {
		e.advanceBundleProgressLocked(inst, bKey, []byte(bKey), bs, &act)
	}
	inst.mu.Unlock()

	e.finishWorkAndDispatch(instanceID, inst, act)
}

// BroadcastEchoFragments broadcasts RA_FAST_ECHO_FRAG on dataProto when a missing replica receives
// Merkle-verified index-nodeID shards via APID_FAST_FWD_SHARD in a partial-dispersal slow path.
func (e *FastCTEngine) BroadcastEchoFragments(
	instanceID int,
	digests [][]byte,
	slots []message.RASlotFragment,
) {
	m := len(digests)
	if instanceID < 0 || m == 0 || len(slots) != m {
		return
	}
	cleanDigests := make([][]byte, m)
	clonedSlots := make([]message.RASlotFragment, m)
	for idx := 0; idx < m; idx++ {
		sl := slots[idx]
		if len(digests[idx]) != sha256.Size || len(sl.Root) != sha256.Size || len(sl.Fragment) == 0 {
			return
		}
		if !cryptolib.VerifyMerkleProof(sl.Root, int(e.nodeID), e.n, sl.Fragment, sl.Branch) {
			return
		}
		dCopy := make([]byte, sha256.Size)
		copy(dCopy, digests[idx])
		cleanDigests[idx] = dCopy

		rCopy := make([]byte, sha256.Size)
		copy(rCopy, sl.Root)
		fCopy := make([]byte, len(sl.Fragment))
		copy(fCopy, sl.Fragment)
		var sCopy []byte
		if len(sl.Sig) > 0 {
			sCopy = make([]byte, len(sl.Sig))
			copy(sCopy, sl.Sig)
		}
		clonedSlots[idx] = message.RASlotFragment{
			Root:     rCopy,
			Branch:   cloneBytes2D(sl.Branch),
			Fragment: fCopy,
			Sig:      sCopy,
		}
	}

	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return
	}
	bundleHash := ComputeFastBundleHash(cleanDigests)
	bKey := string(bundleHash)

	var act fastCTActions
	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	bs := inst.getOrCreateBundleLocked(bKey, cleanDigests)
	if bs.hasFull {
		inst.mu.Unlock()
		return
	}
	if !inst.canPullFrags {
		inst.canPullFrags = true
	}
	inst.mu.Unlock()

	e.broadcastOn(e.dataProto, message.RAMessage{
		Mtype:    message.RA_FAST_ECHO_FRAG,
		Instance: instanceID,
		Source:   e.nodeID,
		Hash:     bundleHash,
		Value:    packFastDigests(cleanDigests),
		Slots:    clonedSlots,
	})
	e.finishWorkAndDispatch(instanceID, inst, act)
}

func (e *FastCTEngine) insertVerifiedShardsLocked(
	bs *fastCTBundleState,
	source int64,
	slots []message.RASlotFragment,
) {
	if len(slots) != len(bs.digests) {
		return
	}
	srcIdx := int(source)
	for idx, sl := range slots {
		rKey := string(sl.Root)
		if bs.badRoots[idx][rKey] {
			continue
		}
		tree, ok := bs.slotTrees[idx][rKey]
		if !ok {
			tree = &fastSlotShardTree{
				shards:  make([][]byte, e.n),
				present: make([]bool, e.n),
			}
			bs.slotTrees[idx][rKey] = tree
		}
		if !tree.present[srcIdx] {
			fCopy := make([]byte, len(sl.Fragment))
			copy(fCopy, sl.Fragment)
			tree.shards[srcIdx] = fCopy
			tree.present[srcIdx] = true
			tree.count++
		}
	}
}

func (e *FastCTEngine) HandleMsg(raw []byte) {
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
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid Fast-CT-RA MAC from node %d", msg.Source))
		return
	}
	switch msg.Mtype {
	case message.RA_FAST_ECHO_FULL, message.RA_FAST_ECHO_FRAG, message.RA_FAST_READY, message.RA_FAST_FRAG_REQ, message.RA_FAST_FRAG_RESP:
	default:
		return
	}

	inst, active := e.getOrCreate(msg.Instance)
	if !active {
		return
	}

	var act fastCTActions

	switch msg.Mtype {
	case message.RA_FAST_ECHO_FULL:
		if len(msg.Slots) == 0 || len(msg.Slots) > message.MaxRetiBundleSlots {
			return
		}
		digests := make([][]byte, len(msg.Slots))
		hasAllSigs := true
		for idx, sl := range msg.Slots {
			if len(sl.Root) != sha256.Size {
				return
			}
			dCopy := make([]byte, sha256.Size)
			copy(dCopy, sl.Root)
			digests[idx] = dCopy
			if len(sl.Sig) == 0 {
				hasAllSigs = false
			}
		}
		bundleHash := ComputeFastBundleHash(digests)
		if len(msg.Hash) > 0 && !bytes.Equal(msg.Hash, bundleHash) {
			return
		}
		var sigs [][]byte
		if hasAllSigs {
			sigs = make([][]byte, len(msg.Slots))
			for idx, sl := range msg.Slots {
				sCopy := make([]byte, len(sl.Sig))
				copy(sCopy, sl.Sig)
				sigs[idx] = sCopy
			}
			if obs := e.echoSigCallback(); obs != nil {
				obs(msg.Instance, digests, sigs)
			}
		}

		bKey := string(bundleHash)
		inst.mu.Lock()
		if inst.decided {
			inst.mu.Unlock()
			return
		}
		if _, dup := inst.echoFullSenders[msg.Source]; dup {
			inst.mu.Unlock()
			return
		}
		inst.echoFullSenders[msg.Source] = bKey
		bs := inst.getOrCreateBundleLocked(bKey, digests)
		if len(bs.digests) != len(msg.Slots) {
			inst.mu.Unlock()
			return
		}
		if len(bs.sigs) == 0 && len(sigs) == len(bs.digests) {
			bs.sigs = sigs
		}
		bs.echoFullPeers[msg.Source] = struct{}{}
		bs.echoFullCount++
		if bs.pullingFrags && !bs.hasFull && msg.Source != e.nodeID {
			if _, asked := bs.fragQueried[msg.Source]; !asked {
				bs.fragQueried[msg.Source] = struct{}{}
				hCopy := make([]byte, len(bundleHash))
				copy(hCopy, bundleHash)
				act.fragReqs = append(act.fragReqs, fastCTFragReq{
					dest: msg.Source,
					hash: hCopy,
				})
			}
		}
		e.advanceBundleProgressLocked(inst, bKey, bundleHash, bs, &act)
		inst.mu.Unlock()

	case message.RA_FAST_ECHO_FRAG:
		if len(msg.Slots) == 0 || len(msg.Slots) > message.MaxRetiBundleSlots {
			return
		}
		digests, ok := unpackFastDigests(msg.Value, len(msg.Slots))
		if !ok {
			return
		}
		bundleHash := ComputeFastBundleHash(digests)
		if len(msg.Hash) > 0 && !bytes.Equal(msg.Hash, bundleHash) {
			return
		}
		hasAllSigs := true
		for _, sl := range msg.Slots {
			if len(sl.Root) != sha256.Size || len(sl.Fragment) == 0 {
				return
			}
			if !cryptolib.VerifyMerkleProof(sl.Root, int(msg.Source), e.n, sl.Fragment, sl.Branch) {
				e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Fast-CT-RA Security] invalid Merkle proof in ECHO-FRAG from node %d", msg.Source))
				return
			}
			if len(sl.Sig) == 0 {
				hasAllSigs = false
			}
		}
		var sigs [][]byte
		if hasAllSigs {
			sigs = make([][]byte, len(msg.Slots))
			for idx, sl := range msg.Slots {
				sCopy := make([]byte, len(sl.Sig))
				copy(sCopy, sl.Sig)
				sigs[idx] = sCopy
			}
			if obs := e.echoSigCallback(); obs != nil {
				obs(msg.Instance, digests, sigs)
			}
		}

		bKey := string(bundleHash)
		inst.mu.Lock()
		if inst.decided {
			inst.mu.Unlock()
			return
		}
		bs := inst.getOrCreateBundleLocked(bKey, digests)
		if len(bs.digests) != len(msg.Slots) {
			inst.mu.Unlock()
			return
		}
		if bs.echoFragCounts[msg.Source] >= e.q.FSize()+1 {
			inst.mu.Unlock()
			return
		}
		bs.echoFragCounts[msg.Source]++
		if len(bs.sigs) == 0 && len(sigs) == len(bs.digests) {
			bs.sigs = sigs
		}
		if !bs.hasFull {
			e.insertVerifiedShardsLocked(bs, msg.Source, msg.Slots)
			e.advanceBundleProgressLocked(inst, bKey, bundleHash, bs, &act)
		}
		inst.mu.Unlock()

	case message.RA_FAST_READY:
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

		if inst.readyCounts[bKey] >= e.q.SQuorumSize() && !inst.readySent {
			e.markReadySentLocked(inst, bKey, msg.Hash, &act)
		}
		if inst.readyCounts[bKey] >= e.q.QuorumSize() {
			inst.readyQuorum = bKey
		}
		if bs, exists := inst.bundles[bKey]; exists {
			e.advanceBundleProgressLocked(inst, bKey, msg.Hash, bs, &act)
		}
		inst.mu.Unlock()

	case message.RA_FAST_FRAG_REQ:
		if len(msg.Hash) != sha256.Size || msg.Source == e.nodeID {
			return
		}
		bKey := string(msg.Hash)
		inst.mu.Lock()
		if bs, exists := inst.bundles[bKey]; exists {
			if _, served := bs.servedFragReqs[msg.Source]; !served {
				bs.pendingFragReqs[msg.Source] = struct{}{}
				e.flushPendingFragReqsLocked(bs, bKey, msg.Hash, &act)
			}
		} else if inst.earlyFragReqPeer[msg.Source] < 4 {
			inst.earlyFragReqPeer[msg.Source]++
			waiters, ok := inst.earlyFragReqs[bKey]
			if !ok {
				waiters = make(map[int64]struct{})
				inst.earlyFragReqs[bKey] = waiters
			}
			waiters[msg.Source] = struct{}{}
		}
		inst.mu.Unlock()

	case message.RA_FAST_FRAG_RESP:
		if len(msg.Hash) != sha256.Size || len(msg.Slots) == 0 || len(msg.Slots) > message.MaxRetiBundleSlots {
			return
		}
		for _, sl := range msg.Slots {
			if len(sl.Root) != sha256.Size || len(sl.Fragment) == 0 {
				return
			}
			if !cryptolib.VerifyMerkleProof(sl.Root, int(msg.Source), e.n, sl.Fragment, sl.Branch) {
				e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Fast-CT-RA Security] invalid Merkle proof in FRAG-RESP from node %d", msg.Source))
				return
			}
		}
		bKey := string(msg.Hash)
		inst.mu.Lock()
		if inst.decided {
			inst.mu.Unlock()
			return
		}
		bs, exists := inst.bundles[bKey]
		if !exists || len(bs.digests) != len(msg.Slots) {
			inst.mu.Unlock()
			return
		}
		if _, dup := bs.fragRespSenders[msg.Source]; dup {
			inst.mu.Unlock()
			return
		}
		bs.fragRespSenders[msg.Source] = struct{}{}
		if !bs.hasFull {
			e.insertVerifiedShardsLocked(bs, msg.Source, msg.Slots)
			e.advanceBundleProgressLocked(inst, bKey, msg.Hash, bs, &act)
		}
		inst.mu.Unlock()
	}

	e.finishWorkAndDispatch(msg.Instance, inst, act)
}

func (e *FastCTEngine) QueryValues(instanceID int) ([][]byte, bool) {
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

func (e *FastCTEngine) WaitDecide(ctx context.Context, instanceID int) ([][]byte, error) {
	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return nil, fmt.Errorf("Fast-CT-RA instance %d already pruned", instanceID)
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

// ReleaseDecidedPayloads drops the duplicate decidedVals copy once the upper layer has extracted
// transactions, while keeping bs.decoded available until ClearInstancesBefore so any late peer's
// RA_FAST_FRAG_REQ can still be served lazily on demand.
func (e *FastCTEngine) ReleaseDecidedPayloads(instanceID int) {
	e.mu.Lock()
	inst := e.instances[instanceID]
	e.mu.Unlock()
	if inst == nil {
		return
	}
	inst.mu.Lock()
	inst.decidedVals = nil
	inst.mu.Unlock()
}

func (e *FastCTEngine) ClearInstancesBefore(minInstanceID int) {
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
