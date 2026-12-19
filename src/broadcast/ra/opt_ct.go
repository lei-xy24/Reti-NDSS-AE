package ra

import (
	"bytes"
	"context"
	"crypto/sha256"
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

type optCTFragSend struct {
	dest  int64
	hash  []byte
	slots []message.RASlotFragment
}

type optCTFragReq struct {
	dest int64
	hash []byte
}

type optCTActions struct {
	sendReady     bool
	readyHash     []byte
	fragReqs      []optCTFragReq
	fragResps     []optCTFragSend
	newlyDecided  bool
	decidedVals   [][]byte
	needFullCheck bool
	needFastDec   bool
	rootsSnap     [][]byte
	shardsSnap    [][][]byte
	targetBS      *optCTBundleState
	targetHash    []byte
	targetKey     string
}

type optCTBundleState struct {
	roots           [][]byte
	shardsBySlot    [][][]byte // [slotIdx][replicaIdx] -> shard
	shardPresent    []bool
	shardCount      int
	echoCount       int
	echoFullSenders map[int64]struct{}
	fragQueried     map[int64]struct{}
	pullingFrags    bool
	myVerifiedSlots []message.RASlotFragment
	pendingFragReqs map[int64]struct{}
	servedFragReqs  map[int64]struct{}
	decoded         [][]byte
	codewordOK      bool
	checkingFull    bool
	checkedFull     bool
	deciding        bool
}

type optCTInstance struct {
	mu               sync.Mutex
	proposed         bool
	canPullFrags     bool
	readySent        bool
	decided          bool
	decidedVals      [][]byte
	done             chan struct{}
	echoSenders      map[int64]string
	bundles          map[string]*optCTBundleState
	readySenders     map[int64]string
	readyCounts      map[string]int
	readyQuorum      string
	earlyFragReqPeer map[int64]int
	earlyFragReqs    map[string]map[int64]struct{}
}

func newOptCTInstance() *optCTInstance {
	return &optCTInstance{
		done:             make(chan struct{}),
		echoSenders:      make(map[int64]string),
		bundles:          make(map[string]*optCTBundleState),
		readySenders:     make(map[int64]string),
		readyCounts:      make(map[string]int),
		earlyFragReqPeer: make(map[int64]int),
		earlyFragReqs:    make(map[string]map[int64]struct{}),
	}
}

func (inst *optCTInstance) getOrCreateBundleLocked(bKey string, roots [][]byte, n int) *optCTBundleState {
	bs, exists := inst.bundles[bKey]
	if !exists {
		shards := make([][][]byte, len(roots))
		for i := range shards {
			shards[i] = make([][]byte, n)
		}
		pending := make(map[int64]struct{})
		if early, ok := inst.earlyFragReqs[bKey]; ok {
			for p := range early {
				pending[p] = struct{}{}
			}
			delete(inst.earlyFragReqs, bKey)
		}
		bs = &optCTBundleState{
			roots:           cloneBytes2D(roots),
			shardsBySlot:    shards,
			shardPresent:    make([]bool, n),
			echoFullSenders: make(map[int64]struct{}),
			fragQueried:     make(map[int64]struct{}),
			pendingFragReqs: pending,
			servedFragReqs:  make(map[int64]struct{}),
		}
		inst.bundles[bKey] = bs
	}
	return bs
}

func cloneRASlotsNoSig(in []message.RASlotFragment) []message.RASlotFragment {
	out := make([]message.RASlotFragment, len(in))
	for i, sl := range in {
		rCopy := make([]byte, len(sl.Root))
		copy(rCopy, sl.Root)
		var fCopy []byte
		if len(sl.Fragment) > 0 {
			fCopy = make([]byte, len(sl.Fragment))
			copy(fCopy, sl.Fragment)
		}
		out[i] = message.RASlotFragment{
			Root:     rCopy,
			Branch:   cloneBytes2D(sl.Branch),
			Fragment: fCopy,
		}
	}
	return out
}

// OptCTEngine implements Optimistic Shard-less Reliable Agreement (reti.md Section 2.1):
// replicas already holding full codeword-verified values send header-only ECHO-FULL (0 shard bytes),
// falling back to ECHO-FRAG / on-demand REQ-FRAG -> FRAG-RESP only when a peer missed SEND.
type OptCTEngine struct {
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
	instances         map[int]*optCTInstance
	onDecide          func(instanceID int, vals [][]byte)
	onEchoSigs        func(instanceID int, roots [][]byte, sigs [][]byte)
}

func NewOptCTEngine(
	nodeID int64,
	n int,
	dataProto message.ProtocolType,
	ctrlProto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *OptCTEngine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	if ctrlProto == 0 {
		ctrlProto = dataProto
	}
	return &OptCTEngine{
		nodeID:    nodeID,
		n:         n,
		q:         quorum.NewParams(n),
		dataProto: dataProto,
		ctrlProto: ctrlProto,
		crypto:    crypto,
		transport: transport,
		log:       log,
		instances: make(map[int]*optCTInstance),
	}
}

func (e *OptCTEngine) SetDecideHandler(fn func(instanceID int, vals [][]byte)) {
	e.mu.Lock()
	e.onDecide = fn
	e.mu.Unlock()
}

func (e *OptCTEngine) SetEchoSigObserver(fn func(instanceID int, roots [][]byte, sigs [][]byte)) {
	e.mu.Lock()
	e.onEchoSigs = fn
	e.mu.Unlock()
}

func (e *OptCTEngine) decideCallback() func(int, [][]byte) {
	e.mu.Lock()
	fn := e.onDecide
	e.mu.Unlock()
	return fn
}

func (e *OptCTEngine) echoSigCallback() func(int, [][]byte, [][]byte) {
	e.mu.Lock()
	fn := e.onEchoSigs
	e.mu.Unlock()
	return fn
}

func (e *OptCTEngine) getOrCreate(instanceID int) (*optCTInstance, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.minActiveInstance > 0 && instanceID < e.minActiveInstance {
		return nil, false
	}
	inst, ok := e.instances[instanceID]
	if !ok {
		inst = newOptCTInstance()
		e.instances[instanceID] = inst
	}
	return inst, true
}

func (e *OptCTEngine) broadcastOn(proto message.ProtocolType, msg message.RAMessage) {
	raw, err := msg.Serialize()
	if err != nil {
		return
	}
	e.transport.Broadcast(proto, raw)
}

func (e *OptCTEngine) unicastOn(dest int64, proto message.ProtocolType, msg message.RAMessage) {
	raw, err := msg.Serialize()
	if err != nil {
		return
	}
	e.transport.SendTo(dest, proto, raw)
}

func (e *OptCTEngine) snapshotShardsLocked(bs *optCTBundleState) ([][]byte, [][][]byte) {
	roots := cloneBytes2D(bs.roots)
	shards := make([][][]byte, len(bs.shardsBySlot))
	for i := range bs.shardsBySlot {
		row := make([][]byte, len(bs.shardsBySlot[i]))
		copy(row, bs.shardsBySlot[i])
		shards[i] = row
	}
	return roots, shards
}

func (e *OptCTEngine) flushPendingFragReqsLocked(bs *optCTBundleState, bundleHash []byte, act *optCTActions) {
	if len(bs.myVerifiedSlots) == 0 || len(bs.pendingFragReqs) == 0 {
		return
	}
	hCopy := make([]byte, len(bundleHash))
	copy(hCopy, bundleHash)
	slotsSnap := cloneRASlotsNoSig(bs.myVerifiedSlots)
	for dest := range bs.pendingFragReqs {
		if _, served := bs.servedFragReqs[dest]; !served {
			bs.servedFragReqs[dest] = struct{}{}
			act.fragResps = append(act.fragResps, optCTFragSend{
				dest:  dest,
				hash:  hCopy,
				slots: slotsSnap,
			})
		}
	}
	bs.pendingFragReqs = make(map[int64]struct{})
}

func (e *OptCTEngine) queueMissingFragPullsLocked(bs *optCTBundleState, bundleHash []byte, act *optCTActions) {
	bs.pullingFrags = true
	hCopy := make([]byte, len(bundleHash))
	copy(hCopy, bundleHash)
	for peer := range bs.echoFullSenders {
		if peer == e.nodeID {
			continue
		}
		if bs.shardPresent[int(peer)] {
			continue
		}
		if _, asked := bs.fragQueried[peer]; !asked {
			bs.fragQueried[peer] = struct{}{}
			act.fragReqs = append(act.fragReqs, optCTFragReq{
				dest: peer,
				hash: hCopy,
			})
		}
	}
}

func (e *OptCTEngine) advanceBundleProgressLocked(
	inst *optCTInstance,
	bKey string,
	bundleHash []byte,
	bs *optCTBundleState,
	act *optCTActions,
) {
	if inst.decided {
		return
	}

	// Rule 1 (reti.md Section 2.1 lines 112-120): upon n - f valid ECHO for the same h.
	if bs.echoCount >= e.q.QuorumSize() && !inst.readySent {
		if bs.codewordOK && len(bs.decoded) == len(bs.roots) {
			bs.checkedFull = true
			inst.readySent = true
			act.sendReady = true
			act.readyHash = make([]byte, len(bundleHash))
			copy(act.readyHash, bundleHash)
		} else if inst.canPullFrags && !bs.checkedFull && !bs.checkingFull {
			e.queueMissingFragPullsLocked(bs, bundleHash, act)
			if bs.shardCount >= e.q.SQuorumSize() {
				bs.checkingFull = true
				act.needFullCheck = true
				act.rootsSnap, act.shardsSnap = e.snapshotShardsLocked(bs)
				act.targetBS = bs
				act.targetHash = make([]byte, len(bundleHash))
				copy(act.targetHash, bundleHash)
				act.targetKey = bKey
			}
		}
	}

	// Rule 2 (reti.md Section 2.1 lines 125-129): upon n - f READY(h).
	if !inst.decided && inst.readyQuorum == bKey {
		if len(bs.decoded) == len(bs.roots) {
			inst.decided = true
			shared := shareImmutableBytes2D(bs.decoded)
			inst.decidedVals = shared
			act.decidedVals = shared
			act.newlyDecided = true
			close(inst.done)
		} else if inst.canPullFrags {
			e.queueMissingFragPullsLocked(bs, bundleHash, act)
			if bs.shardCount >= e.q.SQuorumSize() && !bs.deciding && !act.needFullCheck && !bs.checkingFull {
				bs.deciding = true
				act.needFastDec = true
				act.rootsSnap, act.shardsSnap = e.snapshotShardsLocked(bs)
				act.targetBS = bs
				act.targetHash = make([]byte, len(bundleHash))
				copy(act.targetHash, bundleHash)
				act.targetKey = bKey
			}
		}
	}
}

func (e *OptCTEngine) decodeAndBuildMySlotsParallel(
	roots [][]byte,
	shardsBySlot [][][]byte,
	verifyFullCodeword bool,
) ([][]byte, []message.RASlotFragment, bool) {
	m := len(roots)
	k := e.q.SQuorumSize()
	numN := e.n
	selfIdx := int(e.nodeID)
	decoded := make([][]byte, m)
	var mySlots []message.RASlotFragment
	if verifyFullCodeword {
		mySlots = make([]message.RASlotFragment, m)
	}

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
					reRoot, proofs := cryptolib.BuildMerkleTree(fullShards)
					if !bytes.Equal(reRoot, roots[idx]) {
						failed.Store(true)
						return
					}
					mySlots[idx] = message.RASlotFragment{
						Root:     reRoot,
						Branch:   proofs[selfIdx],
						Fragment: fullShards[selfIdx],
					}
				}
				decoded[idx] = payload
			}
		}()
	}
	wg.Wait()
	if failed.Load() {
		return nil, nil, false
	}
	return decoded, mySlots, true
}

func (e *OptCTEngine) finishDecodeAndDispatch(instanceID int, inst *optCTInstance, act optCTActions) {
	if act.needFullCheck || act.needFastDec {
		vals, mySlots, ok := e.decodeAndBuildMySlotsParallel(act.rootsSnap, act.shardsSnap, act.needFullCheck)
		var post optCTActions
		inst.mu.Lock()
		bs := act.targetBS
		if act.needFullCheck {
			bs.checkingFull = false
			bs.checkedFull = true
			if ok {
				bs.decoded = shareImmutableBytes2D(vals)
				bs.codewordOK = true
				if len(bs.myVerifiedSlots) == 0 && len(mySlots) == len(bs.roots) {
					bs.myVerifiedSlots = cloneRASlotsNoSig(mySlots)
					e.flushPendingFragReqsLocked(bs, act.targetHash, &post)
				}
				if !inst.readySent && !inst.decided {
					inst.readySent = true
					post.sendReady = true
					post.readyHash = act.targetHash
				}
			}
		}
		if act.needFastDec {
			bs.deciding = false
			if ok && len(bs.decoded) == 0 {
				bs.decoded = shareImmutableBytes2D(vals)
			}
		}
		if !inst.decided && inst.readyQuorum == act.targetKey && len(bs.decoded) == len(bs.roots) {
			inst.decided = true
			shared := shareImmutableBytes2D(bs.decoded)
			inst.decidedVals = shared
			post.decidedVals = shared
			post.newlyDecided = true
			close(inst.done)
		}
		inst.mu.Unlock()

		if post.sendReady {
			act.sendReady = true
			act.readyHash = post.readyHash
		}
		if len(post.fragResps) > 0 {
			act.fragResps = append(act.fragResps, post.fragResps...)
		}
		if post.newlyDecided {
			act.newlyDecided = true
			act.decidedVals = post.decidedVals
		}
	}

	for _, rq := range act.fragReqs {
		e.unicastOn(rq.dest, e.ctrlProto, message.RAMessage{
			Mtype:    message.RA_OPT_FRAG_REQ,
			Instance: instanceID,
			Source:   e.nodeID,
			Hash:     rq.hash,
		})
	}
	for _, rp := range act.fragResps {
		e.unicastOn(rp.dest, e.dataProto, message.RAMessage{
			Mtype:    message.RA_OPT_FRAG_RESP,
			Instance: instanceID,
			Source:   e.nodeID,
			Hash:     rp.hash,
			Slots:    rp.slots,
		})
	}
	if act.sendReady {
		e.broadcastOn(e.ctrlProto, message.RAMessage{
			Mtype:    message.RA_OPT_READY,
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

// ProposeFull executes Optimistic CT-RA r-propose when this replica already holds codeword-verified full values:
// it caches local column-nodeID shards for on-demand FRAG-RESP and broadcasts header-only ECHO-FULL (0 shard bytes).
func (e *OptCTEngine) ProposeFull(
	instanceID int,
	roots [][]byte,
	sigs [][]byte,
	fullVals [][]byte,
	myVerifiedSlots []message.RASlotFragment,
) {
	m := len(roots)
	if instanceID < 0 || m == 0 || len(fullVals) != m || len(myVerifiedSlots) != m {
		return
	}
	hdrSlots := make([]message.RASlotFragment, m)
	cleanMySlots := make([]message.RASlotFragment, m)
	cleanRoots := make([][]byte, m)
	for idx := 0; idx < m; idx++ {
		if len(roots[idx]) != sha256.Size || len(myVerifiedSlots[idx].Fragment) == 0 {
			return
		}
		rCopy := make([]byte, sha256.Size)
		copy(rCopy, roots[idx])
		cleanRoots[idx] = rCopy
		var sCopy []byte
		if idx < len(sigs) && len(sigs[idx]) > 0 {
			sCopy = make([]byte, len(sigs[idx]))
			copy(sCopy, sigs[idx])
		}
		hdrSlots[idx] = message.RASlotFragment{
			Root: rCopy,
			Sig:  sCopy,
		}
		fCopy := make([]byte, len(myVerifiedSlots[idx].Fragment))
		copy(fCopy, myVerifiedSlots[idx].Fragment)
		cleanMySlots[idx] = message.RASlotFragment{
			Root:     rCopy,
			Branch:   cloneBytes2D(myVerifiedSlots[idx].Branch),
			Fragment: fCopy,
		}
	}

	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return
	}
	bundleHash := ComputeBundleHash(cleanRoots)
	bKey := string(bundleHash)

	var act optCTActions
	inst.mu.Lock()
	alreadyProposed := inst.proposed
	inst.proposed = true

	bs := inst.getOrCreateBundleLocked(bKey, cleanRoots, e.n)
	if len(bs.roots) == m {
		bs.decoded = shareImmutableBytes2D(fullVals)
		bs.codewordOK = true
		if len(bs.myVerifiedSlots) == 0 {
			bs.myVerifiedSlots = cleanMySlots
		}
		if !bs.shardPresent[int(e.nodeID)] {
			for idx := 0; idx < m; idx++ {
				bs.shardsBySlot[idx][int(e.nodeID)] = cleanMySlots[idx].Fragment
			}
			bs.shardPresent[int(e.nodeID)] = true
			bs.shardCount++
		}
		e.flushPendingFragReqsLocked(bs, bundleHash, &act)
		e.advanceBundleProgressLocked(inst, bKey, bundleHash, bs, &act)
	}
	inst.mu.Unlock()

	if !alreadyProposed {
		e.broadcastOn(e.ctrlProto, message.RAMessage{
			Mtype:    message.RA_OPT_ECHO_FULL,
			Instance: instanceID,
			Source:   e.nodeID,
			Hash:     bundleHash,
			Slots:    hdrSlots,
		})
	}
	e.finishDecodeAndDispatch(instanceID, inst, act)
}

// MarkNeedFragments enables on-demand REQ-FRAG pulling for instanceID when the local replica
// enters p-recover without holding full dispersed values locally (V = ⊥).
func (e *OptCTEngine) MarkNeedFragments(instanceID int) {
	if instanceID < 0 {
		return
	}
	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return
	}
	var act optCTActions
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

	e.finishDecodeAndDispatch(instanceID, inst, act)
}

// ProposeFragments executes fallback Optimistic CT-RA r-propose carrying verified index-nodeID fragments (ECHO-FRAG).
func (e *OptCTEngine) ProposeFragments(instanceID int, slots []message.RASlotFragment) {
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
		rCopy := make([]byte, sha256.Size)
		copy(rCopy, sl.Root)
		fCopy := make([]byte, len(sl.Fragment))
		copy(fCopy, sl.Fragment)
		var sCopy []byte
		if len(sl.Sig) > 0 {
			sCopy = make([]byte, len(sl.Sig))
			copy(sCopy, sl.Sig)
		}
		roots[idx] = rCopy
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
	var act optCTActions
	inst.mu.Lock()
	if inst.proposed || inst.decided {
		inst.mu.Unlock()
		return
	}
	inst.proposed = true
	if !inst.canPullFrags {
		inst.canPullFrags = true
		for bKey, bs := range inst.bundles {
			e.advanceBundleProgressLocked(inst, bKey, []byte(bKey), bs, &act)
		}
	}
	inst.mu.Unlock()

	bundleHash := ComputeBundleHash(roots)
	e.broadcastOn(e.dataProto, message.RAMessage{
		Mtype:    message.RA_OPT_ECHO_FRAG,
		Instance: instanceID,
		Source:   e.nodeID,
		Hash:     bundleHash,
		Slots:    clonedSlots,
	})
	e.finishDecodeAndDispatch(instanceID, inst, act)
}

func (e *OptCTEngine) HandleMsg(raw []byte) {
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
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid Opt-CT-RA MAC from node %d", msg.Source))
		return
	}
	switch msg.Mtype {
	case message.RA_OPT_ECHO_FULL, message.RA_OPT_ECHO_FRAG, message.RA_OPT_READY, message.RA_OPT_FRAG_REQ, message.RA_OPT_FRAG_RESP:
	default:
		return
	}

	inst, active := e.getOrCreate(msg.Instance)
	if !active {
		return
	}

	var act optCTActions

	switch msg.Mtype {
	case message.RA_OPT_ECHO_FULL, message.RA_OPT_ECHO_FRAG:
		isFrag := msg.Mtype == message.RA_OPT_ECHO_FRAG
		if len(msg.Slots) == 0 || len(msg.Slots) > message.MaxRetiBundleSlots {
			return
		}
		roots := make([][]byte, len(msg.Slots))
		var sigs [][]byte
		hasAllSigs := true
		for idx, sl := range msg.Slots {
			if len(sl.Root) != sha256.Size {
				return
			}
			if isFrag {
				if len(sl.Fragment) == 0 || !cryptolib.VerifyMerkleProof(sl.Root, int(msg.Source), e.n, sl.Fragment, sl.Branch) {
					e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Opt-CT-RA Security] invalid Merkle proof in ECHO-FRAG from node %d", msg.Source))
					return
				}
			}
			rCopy := make([]byte, sha256.Size)
			copy(rCopy, sl.Root)
			roots[idx] = rCopy
			if len(sl.Sig) == 0 {
				hasAllSigs = false
			}
		}
		bundleHash := ComputeBundleHash(roots)
		if len(msg.Hash) > 0 && !bytes.Equal(msg.Hash, bundleHash) {
			return
		}
		if hasAllSigs {
			sigs = make([][]byte, len(msg.Slots))
			for idx, sl := range msg.Slots {
				sCopy := make([]byte, len(sl.Sig))
				copy(sCopy, sl.Sig)
				sigs[idx] = sCopy
			}
			if obs := e.echoSigCallback(); obs != nil {
				obs(msg.Instance, roots, sigs)
			}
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
		bs := inst.getOrCreateBundleLocked(bKey, roots, e.n)
		if len(bs.roots) != len(msg.Slots) {
			inst.mu.Unlock()
			return
		}
		bs.echoCount++
		if isFrag {
			if !bs.shardPresent[int(msg.Source)] {
				for idx, sl := range msg.Slots {
					fCopy := make([]byte, len(sl.Fragment))
					copy(fCopy, sl.Fragment)
					bs.shardsBySlot[idx][int(msg.Source)] = fCopy
				}
				bs.shardPresent[int(msg.Source)] = true
				bs.shardCount++
			}
		} else {
			bs.echoFullSenders[msg.Source] = struct{}{}
			if bs.pullingFrags && len(bs.decoded) == 0 && !bs.shardPresent[int(msg.Source)] && msg.Source != e.nodeID {
				if _, asked := bs.fragQueried[msg.Source]; !asked {
					bs.fragQueried[msg.Source] = struct{}{}
					hCopy := make([]byte, len(bundleHash))
					copy(hCopy, bundleHash)
					act.fragReqs = append(act.fragReqs, optCTFragReq{
						dest: msg.Source,
						hash: hCopy,
					})
				}
			}
		}
		e.advanceBundleProgressLocked(inst, bKey, bundleHash, bs, &act)
		inst.mu.Unlock()

	case message.RA_OPT_READY:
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
			inst.readySent = true
			act.sendReady = true
			act.readyHash = make([]byte, sha256.Size)
			copy(act.readyHash, msg.Hash)
		}
		if inst.readyCounts[bKey] >= e.q.QuorumSize() {
			inst.readyQuorum = bKey
			if bs, exists := inst.bundles[bKey]; exists {
				e.advanceBundleProgressLocked(inst, bKey, msg.Hash, bs, &act)
			}
		}
		inst.mu.Unlock()

	case message.RA_OPT_FRAG_REQ:
		if len(msg.Hash) != sha256.Size || msg.Source == e.nodeID {
			return
		}
		bKey := string(msg.Hash)
		inst.mu.Lock()
		if bs, exists := inst.bundles[bKey]; exists {
			if len(bs.myVerifiedSlots) > 0 {
				if _, served := bs.servedFragReqs[msg.Source]; !served {
					bs.servedFragReqs[msg.Source] = struct{}{}
					hCopy := make([]byte, sha256.Size)
					copy(hCopy, msg.Hash)
					act.fragResps = append(act.fragResps, optCTFragSend{
						dest:  msg.Source,
						hash:  hCopy,
						slots: cloneRASlotsNoSig(bs.myVerifiedSlots),
					})
				}
			} else {
				bs.pendingFragReqs[msg.Source] = struct{}{}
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

	case message.RA_OPT_FRAG_RESP:
		if len(msg.Slots) == 0 || len(msg.Slots) > message.MaxRetiBundleSlots {
			return
		}
		roots := make([][]byte, len(msg.Slots))
		for idx, sl := range msg.Slots {
			if len(sl.Root) != sha256.Size || len(sl.Fragment) == 0 {
				return
			}
			if !cryptolib.VerifyMerkleProof(sl.Root, int(msg.Source), e.n, sl.Fragment, sl.Branch) {
				e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Opt-CT-RA Security] invalid Merkle proof in FRAG-RESP from node %d", msg.Source))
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
		bs, exists := inst.bundles[bKey]
		if !exists || len(bs.roots) != len(msg.Slots) || bs.shardPresent[int(msg.Source)] {
			inst.mu.Unlock()
			return
		}
		for idx, sl := range msg.Slots {
			fCopy := make([]byte, len(sl.Fragment))
			copy(fCopy, sl.Fragment)
			bs.shardsBySlot[idx][int(msg.Source)] = fCopy
		}
		bs.shardPresent[int(msg.Source)] = true
		bs.shardCount++
		e.advanceBundleProgressLocked(inst, bKey, bundleHash, bs, &act)
		inst.mu.Unlock()
	}

	e.finishDecodeAndDispatch(msg.Instance, inst, act)
}

func (e *OptCTEngine) QueryValues(instanceID int) ([][]byte, bool) {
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

func (e *OptCTEngine) WaitDecide(ctx context.Context, instanceID int) ([][]byte, error) {
	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return nil, fmt.Errorf("Opt-CT-RA instance %d already pruned", instanceID)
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

func (e *OptCTEngine) ReleaseDecidedPayloads(instanceID int) {
	e.mu.Lock()
	inst := e.instances[instanceID]
	e.mu.Unlock()
	if inst == nil {
		return
	}
	inst.mu.Lock()
	inst.decidedVals = nil
	for _, bs := range inst.bundles {
		bs.decoded = nil
	}
	inst.mu.Unlock()
}

func (e *OptCTEngine) ClearInstancesBefore(minInstanceID int) {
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
