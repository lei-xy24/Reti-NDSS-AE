package apid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"bftlib/src/aba/pisa"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/broadcast/ra"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/ecdsa"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sync"
	"sync/atomic"
	"time"
)

const (
	fastSigDomain            = "FAST-APID"
	defaultMissingSlotGrace  = 4 * time.Millisecond
)

type fastEchoFragBatch struct {
	digests [][]byte
	slots   []message.RASlotFragment
}

type fastShardBuildWork struct {
	recoveryID int
	dealer     int64
	startSlot  int
	endSlot    int
	localSlots []*dispersedSlot
}

type fastActions struct {
	broadcastBot     *message.APIDMessage
	unicastShards    []unicastForward
	needBuildShards  *fastShardBuildWork
	hasProposeFull   bool
	proposeDigests   [][]byte
	proposeSigs      [][]byte
	proposeFullVals  [][]byte
	echoFragBatches  []fastEchoFragBatch
	proposeRABAOne   bool
	proposeRABAZero  bool
	broadcastExit    *message.APIDEquivProof
}

type fastRecoveryInstance struct {
	configuring bool
	configured  bool
	dealer      int64
	startSlot   int
	endSlot     int
	abaID       int

	hasLocalFull        bool
	upgradingLateSend   bool
	botBroadcasted      bool
	retainedBytes       int64
	localSlots          []*dispersedSlot
	buildingShards      bool
	packedDigests       []byte
	perRecipientSlots   [][]message.APIDForwardSlot // [peerIdx][slotOffset], built lazily outside mu on FWD_BOT
	pendingShardTargets map[int64]struct{}
	servedShards        map[int64]struct{}

	pendingBots     map[int64]message.APIDMessage
	pendingShards   map[int64]message.APIDMessage
	pendingExits    []message.APIDMessage
	pendingEchoSigs []pendingEchoSigBatch

	botSenders     map[int64]struct{}
	shardSenders   map[int64]struct{}
	echoedFragKeys map[string]struct{}

	graceClosed bool
	graceWakeCh chan struct{}
	progressCh  chan struct{}

	rabaStarted bool
	rabaOneSent bool
	exitSent    bool

	raDecided  bool
	raInvalid  bool
	raDecideMs int64
	raOutputs  [][]byte
	raReadyCh  chan struct{}

	memoDecided bool
	memoIsBot   bool
	memoVals    [][]byte
}

func newFastRecoveryInstance() *fastRecoveryInstance {
	return &fastRecoveryInstance{
		pendingShardTargets: make(map[int64]struct{}),
		servedShards:        make(map[int64]struct{}),
		pendingBots:         make(map[int64]message.APIDMessage),
		pendingShards:       make(map[int64]message.APIDMessage),
		botSenders:          make(map[int64]struct{}),
		shardSenders:        make(map[int64]struct{}),
		echoedFragKeys:      make(map[string]struct{}),
		graceWakeCh:         make(chan struct{}),
		progressCh:          make(chan struct{}, 1),
		raReadyCh:           make(chan struct{}),
	}
}

func closeFastGraceLocked(rec *fastRecoveryInstance) {
	if !rec.graceClosed {
		rec.graceClosed = true
		close(rec.graceWakeCh)
	}
}

// FastAPIDEngine implements Zero-RS Fast-Path APID with Grace-Window Debouncing and On-Demand RS Fallback
// for Reti-BFT-Fast (consensus = 28):
//   - Dispersal commits directly to d = SHA256(v) signed by ECDSA (0 Reed-Solomon encodings & 0 Merkle trees).
//   - Reception verifies SHA256(v) == d and ECDSA signature in O(L) without erasure coding.
//   - Missing-slot recovery waits a brief grace window for in-flight trans-oceanic SEND packets (upgrading
//     immediately to the 0-RS fast path on arrival) before broadcasting APID_FAST_FWD_BOT to trigger lazy RS shards.
type FastAPIDEngine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	dataProto message.ProtocolType
	ctrlProto message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	fastRA    *ra.FastCTEngine
	raba      *pisa.Engine
	log       *logging.Logger

	mu                 sync.Mutex
	missingSlotGrace   time.Duration
	adaptiveWANGrace   bool
	maxSlotBytes       atomic.Int64
	minActiveRecovery  int
	prunedRecoveryLE   int
	totalRetainedBytes int64
	minKeepSteps       int
	maxKeepSteps       int
	maxRetainedBytes   int64
	minSlotByDealer    []int
	dispersed         []map[int]*dispersedSlot             // [dealer][slot] -> {val, root=SHA256(val), sig}
	slotEquiv         []map[int]map[string][]byte          // [dealer][slot][digest] -> valid ECDSA sig (bounded <= 2)
	recoveries        map[int]*fastRecoveryInstance        // recoveryID -> instance
	dealerRecoveries  []map[int]*fastRecoveryInstance      // [dealer][recoveryID] -> active configured recovery
	onDispersed       func(dealer int64, slot int, val []byte)
	bundleValidator   func(dealer int64, startSlot int, endSlot int, vals [][]byte) bool
}

func NewFastAPIDEngine(
	nodeID int64,
	n int,
	dataProto message.ProtocolType,
	ctrlProto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	fastRA *ra.FastCTEngine,
	pisaRABA *pisa.Engine,
	log *logging.Logger,
) *FastAPIDEngine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	if ctrlProto == 0 {
		ctrlProto = dataProto
	}
	disp := make([]map[int]*dispersedSlot, n)
	equiv := make([]map[int]map[string][]byte, n)
	byDealer := make([]map[int]*fastRecoveryInstance, n)
	for i := 0; i < n; i++ {
		disp[i] = make(map[int]*dispersedSlot)
		equiv[i] = make(map[int]map[string][]byte)
		byDealer[i] = make(map[int]*fastRecoveryInstance)
	}
	eng := &FastAPIDEngine{
		nodeID:           nodeID,
		n:                n,
		q:                quorum.NewParams(n),
		dataProto:        dataProto,
		ctrlProto:        ctrlProto,
		crypto:           crypto,
		transport:        transport,
		fastRA:           fastRA,
		raba:             pisaRABA,
		log:              log,
		missingSlotGrace: defaultMissingSlotGrace,
		minKeepSteps:     minRetiKeepRecoverySteps,
		maxKeepSteps:     maxRetiKeepRecoverySteps,
		maxRetainedBytes: maxRetiRetainedHelpBytes,
		minSlotByDealer:  make([]int, n),
		dispersed:        disp,
		slotEquiv:        equiv,
		recoveries:       make(map[int]*fastRecoveryInstance),
		dealerRecoveries: byDealer,
	}
	if fastRA != nil {
		fastRA.SetDecideHandler(eng.onFastRADecide)
		fastRA.SetEchoSigObserver(eng.onFastRAEchoSigs)
	}
	return eng
}

func (e *FastAPIDEngine) SetMissingSlotGrace(d time.Duration) {
	if d < 0 {
		d = 0
	}
	e.mu.Lock()
	e.missingSlotGrace = d
	e.mu.Unlock()
}

func (e *FastAPIDEngine) SetAdaptiveWANGrace(enable bool) {
	e.mu.Lock()
	e.adaptiveWANGrace = enable
	e.mu.Unlock()
}

func (e *FastAPIDEngine) SetRetentionBudget(minSteps int, maxSteps int, maxBytes int64) {
	e.mu.Lock()
	if minSteps > 0 {
		e.minKeepSteps = minSteps
	}
	if maxSteps >= e.minKeepSteps {
		e.maxKeepSteps = maxSteps
	}
	if maxBytes > 0 {
		e.maxRetainedBytes = maxBytes
	}
	e.mu.Unlock()
}

func (e *FastAPIDEngine) observeSlotBytes(sz int) {
	if sz <= 0 {
		return
	}
	v := int64(sz)
	for {
		cur := e.maxSlotBytes.Load()
		if v <= cur || e.maxSlotBytes.CompareAndSwap(cur, v) {
			return
		}
	}
}

func (e *FastAPIDEngine) computeMissingGrace(dealer int64, startSlot int, endSlot int) (time.Duration, time.Duration) {
	e.mu.Lock()
	base := e.missingSlotGrace
	adaptive := e.adaptiveWANGrace
	missing := 0
	if dealer >= 0 && int(dealer) < len(e.dispersed) {
		dm := e.dispersed[dealer]
		for s := startSlot; s <= endSlot; s++ {
			if dm[s] == nil {
				missing++
			}
		}
	}
	e.mu.Unlock()

	if !adaptive || base <= 0 {
		return base, base
	}
	if missing < 1 {
		missing = 1
	}
	cappedMissing := missing
	if cappedMissing > 3 {
		cappedMissing = 3
	}
	slotBytes := e.maxSlotBytes.Load()
	perSlotMs := (slotBytes * int64(e.n)) / (52 * 1024)
	extra := time.Duration(perSlotMs*int64(cappedMissing)) * time.Millisecond
	slotGrace := base + extra
	if slotGrace < 600*time.Millisecond {
		slotGrace = 600 * time.Millisecond
	}
	if slotGrace > 3500*time.Millisecond {
		slotGrace = 3500 * time.Millisecond
	}
	maxTotal := slotGrace + 2000*time.Millisecond
	if maxTotal > 5500*time.Millisecond {
		maxTotal = 5500 * time.Millisecond
	}
	return slotGrace, maxTotal
}

func (e *FastAPIDEngine) SetDispersedHandler(fn func(dealer int64, slot int, val []byte)) {
	e.mu.Lock()
	e.onDispersed = fn
	e.mu.Unlock()
}

func (e *FastAPIDEngine) SetBundleValidator(fn func(dealer int64, startSlot int, endSlot int, vals [][]byte) bool) {
	e.mu.Lock()
	e.bundleValidator = fn
	e.mu.Unlock()
}

func (e *FastAPIDEngine) validatorCallback() func(int64, int, int, [][]byte) bool {
	e.mu.Lock()
	fn := e.bundleValidator
	e.mu.Unlock()
	return fn
}

func (e *FastAPIDEngine) setFastLocalSlotsLocked(rec *fastRecoveryInstance, slots []*dispersedSlot) {
	if rec.retainedBytes == 0 && len(slots) > 0 {
		sz := sumDispersedSlotBytes(slots)
		rec.retainedBytes = sz
		e.totalRetainedBytes += sz
	}
	rec.localSlots = slots
}

func (e *FastAPIDEngine) getOrCreateRecoveryLocked(recoveryID int) (*fastRecoveryInstance, bool) {
	if e.minActiveRecovery > 0 && recoveryID < e.minActiveRecovery {
		return nil, false
	}
	rec, ok := e.recoveries[recoveryID]
	if !ok {
		rec = newFastRecoveryInstance()
		e.recoveries[recoveryID] = rec
	}
	return rec, true
}

func (e *FastAPIDEngine) recordEquivSigLocked(dealer int64, slot int, digest []byte, sig []byte) {
	if dealer < 0 || int(dealer) >= e.n {
		return
	}
	if slot < e.minSlotByDealer[dealer] {
		return
	}
	m, ok := e.slotEquiv[dealer][slot]
	if !ok {
		m = make(map[string][]byte, 2)
		e.slotEquiv[dealer][slot] = m
	}
	dKey := string(digest)
	if _, exists := m[dKey]; !exists && len(m) < 2 {
		sCopy := make([]byte, len(sig))
		copy(sCopy, sig)
		m[dKey] = sCopy
	}
}

func (e *FastAPIDEngine) hasVerifiedSigLocked(dealer int64, slot int, digest []byte, sig []byte) bool {
	if dealer < 0 || int(dealer) >= e.n {
		return false
	}
	if m, ok := e.slotEquiv[dealer][slot]; ok {
		if existing, exists := m[string(digest)]; exists && bytes.Equal(existing, sig) {
			return true
		}
	}
	return false
}

func (e *FastAPIDEngine) findEquivProofInRangeLocked(dealer int64, startSlot int, endSlot int) *message.APIDEquivProof {
	if dealer < 0 || int(dealer) >= e.n {
		return nil
	}
	for s := startSlot; s <= endSlot; s++ {
		m := e.slotEquiv[dealer][s]
		if len(m) >= 2 {
			return extractEquivProofLocked(s, m)
		}
	}
	return nil
}

func (e *FastAPIDEngine) enterFastExitLocked(rec *fastRecoveryInstance, act *fastActions) {
	closeFastGraceLocked(rec)
	if !rec.rabaStarted {
		rec.rabaStarted = true
		act.proposeRABAZero = true
	}
	if !rec.exitSent {
		if pf := e.findEquivProofInRangeLocked(rec.dealer, rec.startSlot, rec.endSlot); pf != nil {
			rec.exitSent = true
			act.broadcastExit = pf
		}
	}
}

func packSlotDigests(slots []*dispersedSlot) []byte {
	out := make([]byte, len(slots)*sha256.Size)
	for idx, ds := range slots {
		copy(out[idx*sha256.Size:(idx+1)*sha256.Size], ds.root)
	}
	return out
}

func unpackSlotDigests(packed []byte, expected int) ([][]byte, bool) {
	if expected <= 0 || len(packed) != expected*sha256.Size {
		return nil, false
	}
	out := make([][]byte, expected)
	for i := 0; i < expected; i++ {
		d := make([]byte, sha256.Size)
		copy(d, packed[i*sha256.Size:(i+1)*sha256.Size])
		out[i] = d
	}
	return out, true
}

func buildFastPerRecipientSlots(localSlots []*dispersedSlot, sq int, numN int) ([][]message.APIDForwardSlot, []byte) {
	m := len(localSlots)
	if m == 0 || numN <= 0 {
		return nil, nil
	}
	perRecipient := make([][]message.APIDForwardSlot, numN)
	for j := 0; j < numN; j++ {
		perRecipient[j] = make([]message.APIDForwardSlot, m)
	}
	for idx, ds := range localSlots {
		if ds == nil {
			return nil, nil
		}
		shards, ok := ecrbc.ErasureEncoding(ds.val, sq, numN)
		if !ok {
			return nil, nil
		}
		ecRoot, proofs := cryptolib.BuildMerkleTree(shards)
		for j := 0; j < numN; j++ {
			perRecipient[j][idx] = message.APIDForwardSlot{
				Root:     ecRoot,
				Branch:   proofs[j],
				Fragment: shards[j],
				Sig:      ds.sig,
			}
		}
	}
	return perRecipient, packSlotDigests(localSlots)
}

func (e *FastAPIDEngine) queueOrFlushBotShardsLocked(
	recoveryID int,
	rec *fastRecoveryInstance,
	act *fastActions,
) {
	if !rec.hasLocalFull || len(rec.pendingShardTargets) == 0 {
		return
	}
	if rec.perRecipientSlots != nil {
		for dest := range rec.pendingShardTargets {
			if _, served := rec.servedShards[dest]; !served && int(dest) < len(rec.perRecipientSlots) {
				rec.servedShards[dest] = struct{}{}
				act.unicastShards = append(act.unicastShards, unicastForward{
					dest: dest,
					msg: message.APIDMessage{
						Mtype:     message.APID_FAST_FWD_SHARD,
						Instance:  recoveryID,
						Source:    e.nodeID,
						Dealer:    rec.dealer,
						StartSlot: rec.startSlot,
						EndSlot:   rec.endSlot,
						Value:     rec.packedDigests,
						Slots:     rec.perRecipientSlots[int(dest)],
					},
				})
			}
		}
		rec.pendingShardTargets = make(map[int64]struct{})
		return
	}
	if !rec.buildingShards && act.needBuildShards == nil && len(rec.localSlots) > 0 {
		rec.buildingShards = true
		slotsSnap := make([]*dispersedSlot, len(rec.localSlots))
		copy(slotsSnap, rec.localSlots)
		act.needBuildShards = &fastShardBuildWork{
			recoveryID: recoveryID,
			dealer:     rec.dealer,
			startSlot:  rec.startSlot,
			endSlot:    rec.endSlot,
			localSlots: slotsSnap,
		}
	}
}

// Disperse executes Zero-RS p-disperse(v) for (dealer = self, slot):
// commits directly to d = SHA256(v) with a single ECDSA signature (0 RS encodings, 0 Merkle trees).
func (e *FastAPIDEngine) Disperse(slot int, val []byte) {
	e.DisperseWithDigest(slot, val, nil)
}

// DisperseWithDigest executes Zero-RS p-disperse(v) reusing precomputedDigest = SHA256(val) when len(precomputedDigest) == 32.
func (e *FastAPIDEngine) DisperseWithDigest(slot int, val []byte, precomputedDigest []byte) {
	if slot < 1 {
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}
	e.observeSlotBytes(len(val))
	digest := make([]byte, sha256.Size)
	if len(precomputedDigest) == sha256.Size {
		copy(digest, precomputedDigest)
	} else {
		sum := sha256.Sum256(val)
		copy(digest, sum[:])
	}
	sig := ecdsaKS.Sign(ecdsa.FormatAPIDMsg(fastSigDomain, e.nodeID, slot, digest))
	if len(sig) == 0 {
		return
	}
	msg := message.APIDMessage{
		Mtype:  message.APID_FAST_SEND,
		Epoch:  slot,
		Source: e.nodeID,
		Dealer: e.nodeID,
		Digest: digest,
		Value:  val,
		Sig:    sig,
	}
	raw, err := msg.Serialize()
	if err != nil {
		return
	}
	e.transport.Broadcast(e.dataProto, raw)
}

func mergeFastActions(dst *fastActions, src fastActions) {
	if len(src.unicastShards) > 0 {
		dst.unicastShards = append(dst.unicastShards, src.unicastShards...)
	}
	if src.needBuildShards != nil && dst.needBuildShards == nil {
		dst.needBuildShards = src.needBuildShards
	}
	if src.hasProposeFull && !dst.hasProposeFull {
		dst.hasProposeFull = true
		dst.proposeDigests = src.proposeDigests
		dst.proposeSigs = src.proposeSigs
		dst.proposeFullVals = src.proposeFullVals
	}
	if len(src.echoFragBatches) > 0 {
		dst.echoFragBatches = append(dst.echoFragBatches, src.echoFragBatches...)
	}
	if src.broadcastExit != nil && dst.broadcastExit == nil {
		dst.broadcastExit = src.broadcastExit
	}
	if src.proposeRABAOne {
		dst.proposeRABAOne = true
		dst.proposeRABAZero = false
	} else if src.proposeRABAZero && !dst.proposeRABAOne {
		dst.proposeRABAZero = true
	}
}

func (e *FastAPIDEngine) execFastActions(recoveryID int, dealer int64, abaID int, act fastActions) {
	if act.needBuildShards != nil {
		work := act.needBuildShards
		perRecipient, packed := buildFastPerRecipientSlots(work.localSlots, e.q.SQuorumSize(), e.n)
		var post fastActions
		e.mu.Lock()
		if rec, ok := e.recoveries[work.recoveryID]; ok {
			rec.buildingShards = false
			if perRecipient != nil && rec.perRecipientSlots == nil {
				rec.perRecipientSlots = perRecipient
				rec.packedDigests = packed
			}
			if rec.perRecipientSlots != nil {
				e.queueOrFlushBotShardsLocked(work.recoveryID, rec, &post)
			}
		}
		e.mu.Unlock()
		if len(post.unicastShards) > 0 {
			act.unicastShards = append(act.unicastShards, post.unicastShards...)
		}
	}

	if act.broadcastBot != nil {
		e.fastRA.MarkNeedFragments(recoveryID)
		if raw, err := act.broadcastBot.Serialize(); err == nil {
			e.transport.Broadcast(e.ctrlProto, raw)
		}
	}
	for _, uf := range act.unicastShards {
		if raw, err := uf.msg.Serialize(); err == nil {
			e.transport.SendTo(uf.dest, e.dataProto, raw)
		}
	}
	if act.hasProposeFull {
		e.fastRA.UpgradeLocalFullVerified(recoveryID, act.proposeDigests, act.proposeSigs, act.proposeFullVals)
	}
	for _, fb := range act.echoFragBatches {
		e.fastRA.BroadcastEchoFragments(recoveryID, fb.digests, fb.slots)
	}
	if act.broadcastExit != nil {
		exitMsg := message.APIDMessage{
			Mtype:    message.APID_FAST_EXIT,
			Instance: recoveryID,
			Source:   e.nodeID,
			Dealer:   dealer,
			Proof:    act.broadcastExit,
		}
		if raw, err := exitMsg.Serialize(); err == nil {
			e.transport.Broadcast(e.ctrlProto, raw)
		}
	}
	if act.proposeRABAOne {
		e.raba.StartFromRoundZero(abaID, 1)
	} else if act.proposeRABAZero {
		e.raba.StartFromRoundZero(abaID, 0)
	}
}

func (e *FastAPIDEngine) applyEchoSigsLocked(rec *fastRecoveryInstance, digests [][]byte, sigs [][]byte, act *fastActions) {
	m := rec.endSlot - rec.startSlot + 1
	if len(digests) != m || len(sigs) != m {
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}
	for idx := 0; idx < m; idx++ {
		slotNum := rec.startSlot + idx
		if len(digests[idx]) != sha256.Size || len(sigs[idx]) == 0 {
			return
		}
		if !e.hasVerifiedSigLocked(rec.dealer, slotNum, digests[idx], sigs[idx]) {
			if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(fastSigDomain, rec.dealer, slotNum, digests[idx]), sigs[idx]) {
				return
			}
		}
	}
	for idx := 0; idx < m; idx++ {
		e.recordEquivSigLocked(rec.dealer, rec.startSlot+idx, digests[idx], sigs[idx])
	}
	if e.findEquivProofInRangeLocked(rec.dealer, rec.startSlot, rec.endSlot) != nil {
		e.enterFastExitLocked(rec, act)
	}
}

func (e *FastAPIDEngine) onFastRAEchoSigs(recoveryID int, digests [][]byte, sigs [][]byte) {
	var act fastActions
	var dealer int64
	var abaID int

	e.mu.Lock()
	rec, active := e.getOrCreateRecoveryLocked(recoveryID)
	if !active {
		e.mu.Unlock()
		return
	}
	if !rec.configured {
		if len(rec.pendingEchoSigs) < e.n {
			rec.pendingEchoSigs = append(rec.pendingEchoSigs, pendingEchoSigBatch{roots: digests, sigs: sigs})
		}
		e.mu.Unlock()
		return
	}
	dealer = rec.dealer
	abaID = rec.abaID
	e.applyEchoSigsLocked(rec, digests, sigs, &act)
	e.mu.Unlock()

	e.execFastActions(recoveryID, dealer, abaID, act)
}

func (e *FastAPIDEngine) validateAndApplyBotLocked(
	recoveryID int,
	rec *fastRecoveryInstance,
	msg message.APIDMessage,
	act *fastActions,
) {
	if msg.Dealer != rec.dealer || msg.StartSlot != rec.startSlot || msg.EndSlot != rec.endSlot || !msg.IsBot {
		return
	}
	if _, dup := rec.botSenders[msg.Source]; !dup {
		rec.botSenders[msg.Source] = struct{}{}
		if len(rec.botSenders) >= e.q.QuorumSize() {
			e.enterFastExitLocked(rec, act)
		}
	}
	if msg.Source >= 0 && int(msg.Source) < e.n && msg.Source != e.nodeID {
		if _, served := rec.servedShards[msg.Source]; !served {
			rec.pendingShardTargets[msg.Source] = struct{}{}
			e.queueOrFlushBotShardsLocked(recoveryID, rec, act)
		}
	}
}

func (e *FastAPIDEngine) validateAndApplyShardLocked(
	rec *fastRecoveryInstance,
	msg message.APIDMessage,
	act *fastActions,
) {
	if _, dup := rec.shardSenders[msg.Source]; dup {
		return
	}
	if msg.Dealer != rec.dealer || msg.StartSlot != rec.startSlot || msg.EndSlot != rec.endSlot {
		return
	}
	m := rec.endSlot - rec.startSlot + 1
	if len(msg.Slots) != m {
		return
	}
	digests, ok := unpackSlotDigests(msg.Value, m)
	if !ok {
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}

	raSlots := make([]message.RASlotFragment, m)
	ecRoots := make([][]byte, m)
	for idx, sl := range msg.Slots {
		slotNum := rec.startSlot + idx
		if len(sl.Root) != sha256.Size || len(sl.Fragment) == 0 || len(sl.Sig) == 0 {
			return
		}
		if !cryptolib.VerifyMerkleProof(sl.Root, int(e.nodeID), e.n, sl.Fragment, sl.Branch) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Fast-APID Security] invalid Merkle proof in FWD-SHARD from node %d", msg.Source))
			return
		}
		if !e.hasVerifiedSigLocked(rec.dealer, slotNum, digests[idx], sl.Sig) {
			if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(fastSigDomain, rec.dealer, slotNum, digests[idx]), sl.Sig) {
				e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Fast-APID Security] invalid ECDSA signature in FWD-SHARD from node %d", msg.Source))
				return
			}
		}
		ecRoots[idx] = sl.Root
		raSlots[idx] = message.RASlotFragment{
			Root:     sl.Root,
			Branch:   sl.Branch,
			Fragment: sl.Fragment,
			Sig:      sl.Sig,
		}
	}

	rec.shardSenders[msg.Source] = struct{}{}
	for idx, sl := range msg.Slots {
		e.recordEquivSigLocked(rec.dealer, rec.startSlot+idx, digests[idx], sl.Sig)
	}

	if !rec.hasLocalFull && !rec.raDecided {
		ecKey := string(ra.ComputeFastBundleHash(ecRoots))
		if _, echoed := rec.echoedFragKeys[ecKey]; !echoed && len(rec.echoedFragKeys) < e.q.FSize()+1 {
			rec.echoedFragKeys[ecKey] = struct{}{}
			act.echoFragBatches = append(act.echoFragBatches, fastEchoFragBatch{
				digests: digests,
				slots:   raSlots,
			})
		}
	}
	if e.findEquivProofInRangeLocked(rec.dealer, rec.startSlot, rec.endSlot) != nil {
		e.enterFastExitLocked(rec, act)
	}
}

func (e *FastAPIDEngine) validateAndApplyExitLocked(
	rec *fastRecoveryInstance,
	msg message.APIDMessage,
	act *fastActions,
) {
	pf := msg.Proof
	if pf == nil || msg.Dealer != rec.dealer || pf.Slot < rec.startSlot || pf.Slot > rec.endSlot {
		return
	}
	if len(pf.Digest1) != sha256.Size || len(pf.Digest2) != sha256.Size || bytes.Equal(pf.Digest1, pf.Digest2) {
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}
	if !e.hasVerifiedSigLocked(rec.dealer, pf.Slot, pf.Digest1, pf.Sig1) {
		if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(fastSigDomain, rec.dealer, pf.Slot, pf.Digest1), pf.Sig1) {
			return
		}
	}
	if !e.hasVerifiedSigLocked(rec.dealer, pf.Slot, pf.Digest2, pf.Sig2) {
		if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(fastSigDomain, rec.dealer, pf.Slot, pf.Digest2), pf.Sig2) {
			return
		}
	}
	e.recordEquivSigLocked(rec.dealer, pf.Slot, pf.Digest1, pf.Sig1)
	e.recordEquivSigLocked(rec.dealer, pf.Slot, pf.Digest2, pf.Sig2)
	rec.exitSent = true
	e.enterFastExitLocked(rec, act)
}

func (e *FastAPIDEngine) onFastRADecide(recoveryID int, vals [][]byte) {
	shared := shareImmutableBytes2D(vals)

	e.mu.Lock()
	rec, active := e.getOrCreateRecoveryLocked(recoveryID)
	if !active {
		e.mu.Unlock()
		return
	}
	configured := rec.configured
	dealer := rec.dealer
	startSlot := rec.startSlot
	endSlot := rec.endSlot
	abaID := rec.abaID
	validator := e.bundleValidator
	alreadyValidated := rec.hasLocalFull && slotsMatchImmutableVals(rec.localSlots, shared)
	if !rec.raDecided {
		rec.raOutputs = shared
		rec.raDecided = true
		rec.raDecideMs = utils.MakeTimestamp()
		closeFastGraceLocked(rec)
		close(rec.raReadyCh)
	}
	e.mu.Unlock()

	if !configured {
		return
	}

	valid := true
	if !alreadyValidated && validator != nil && !validator(dealer, startSlot, endSlot, shared) {
		valid = false
	}

	var act fastActions
	e.mu.Lock()
	rec, active = e.getOrCreateRecoveryLocked(recoveryID)
	if !active {
		e.mu.Unlock()
		return
	}
	if !valid {
		rec.raInvalid = true
		e.enterFastExitLocked(rec, &act)
	} else if !rec.rabaOneSent {
		rec.rabaStarted = true
		rec.rabaOneSent = true
		act.proposeRABAOne = true
	}
	e.mu.Unlock()

	e.execFastActions(recoveryID, dealer, abaID, act)
}

type lateSendUpgradeCandidate struct {
	recoveryID int
	dealer     int64
	startSlot  int
	endSlot    int
	abaID      int
	slots      []*dispersedSlot
	vals       [][]byte
	digests    [][]byte
	sigs       [][]byte
}

func (e *FastAPIDEngine) collectLocalBundleLocked(
	dealer int64,
	startSlot int,
	endSlot int,
) ([]*dispersedSlot, [][]byte, [][]byte, [][]byte, bool) {
	m := endSlot - startSlot + 1
	slots := make([]*dispersedSlot, m)
	vals := make([][]byte, m)
	digests := make([][]byte, m)
	sigs := make([][]byte, m)
	for idx := 0; idx < m; idx++ {
		ds, ok := e.dispersed[dealer][startSlot+idx]
		if !ok || ds == nil {
			return nil, nil, nil, nil, false
		}
		slots[idx] = ds
		vals[idx] = ds.val
		digests[idx] = ds.root
		sigs[idx] = ds.sig
	}
	return slots, vals, digests, sigs, true
}

func (e *FastAPIDEngine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeAPIDMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Source < 0 || int(msg.Source) >= e.n || msg.Dealer < 0 || int(msg.Dealer) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid Fast-APID MAC from node %d", msg.Source))
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}

	switch msg.Mtype {
	case message.APID_FAST_SEND:
		if msg.Source != msg.Dealer || msg.Epoch < 1 || len(msg.Digest) != sha256.Size {
			return
		}
		// Zero-RS O(L) SHA-256 preimage verification on reception.
		valSum := sha256.Sum256(msg.Value)
		if !bytes.Equal(valSum[:], msg.Digest) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Fast-APID Security] SHA-256 digest mismatch in SEND from node %d", msg.Source))
			return
		}
		if !ecdsaKS.Verify(msg.Dealer, ecdsa.FormatAPIDMsg(fastSigDomain, msg.Dealer, msg.Epoch, msg.Digest), msg.Sig) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Fast-APID Security] invalid dealer ECDSA signature in SEND from node %d", msg.Source))
			return
		}
		e.observeSlotBytes(len(msg.Value))
		digest := capImmutableBytes(msg.Digest)
		valImm := capImmutableBytes(msg.Value)
		sigImm := capImmutableBytes(msg.Sig)

		var firstDispersal bool
		var cb func(int64, int, []byte)
		var cbVal []byte
		var upgrades []lateSendUpgradeCandidate
		var equivActions []struct {
			recID int
			abaID int
			act   fastActions
		}
		var validator func(int64, int, int, [][]byte) bool

		e.mu.Lock()
		if msg.Epoch < e.minSlotByDealer[msg.Dealer] {
			e.mu.Unlock()
			return
		}
		e.recordEquivSigLocked(msg.Dealer, msg.Epoch, digest, sigImm)
		if _, exists := e.dispersed[msg.Dealer][msg.Epoch]; !exists {
			e.dispersed[msg.Dealer][msg.Epoch] = &dispersedSlot{
				val:  valImm,
				root: digest,
				sig:  sigImm,
			}
			firstDispersal = true
			cb = e.onDispersed
			if cb != nil {
				cbVal = valImm
			}
		}
		validator = e.bundleValidator
		for recID, rec := range e.dealerRecoveries[msg.Dealer] {
			if !rec.configured || msg.Epoch < rec.startSlot || msg.Epoch > rec.endSlot {
				continue
			}
			if firstDispersal && !rec.hasLocalFull && !rec.graceClosed {
				select {
				case rec.progressCh <- struct{}{}:
				default:
				}
			}
			if e.findEquivProofInRangeLocked(msg.Dealer, rec.startSlot, rec.endSlot) != nil {
				var eqAct fastActions
				e.enterFastExitLocked(rec, &eqAct)
				equivActions = append(equivActions, struct {
					recID int
					abaID int
					act   fastActions
				}{recID: recID, abaID: rec.abaID, act: eqAct})
			}
			if !rec.hasLocalFull && !rec.upgradingLateSend && !rec.raDecided {
				if slots, vals, digests, sigs, complete := e.collectLocalBundleLocked(msg.Dealer, rec.startSlot, rec.endSlot); complete {
					rec.upgradingLateSend = true
					upgrades = append(upgrades, lateSendUpgradeCandidate{
						recoveryID: recID,
						dealer:     msg.Dealer,
						startSlot:  rec.startSlot,
						endSlot:    rec.endSlot,
						abaID:      rec.abaID,
						slots:      slots,
						vals:       vals,
						digests:    digests,
						sigs:       sigs,
					})
				}
			}
		}
		e.mu.Unlock()

		if firstDispersal && cb != nil {
			cb(msg.Dealer, msg.Epoch, cbVal)
		}
		for _, eq := range equivActions {
			e.execFastActions(eq.recID, msg.Dealer, eq.abaID, eq.act)
		}
		for _, up := range upgrades {
			valid := true
			if validator != nil && !validator(up.dealer, up.startSlot, up.endSlot, up.vals) {
				valid = false
			}
			var act fastActions
			e.mu.Lock()
			if rec, ok := e.recoveries[up.recoveryID]; ok {
				rec.upgradingLateSend = false
				if valid && !rec.hasLocalFull {
					rec.hasLocalFull = true
					e.setFastLocalSlotsLocked(rec, up.slots)
					closeFastGraceLocked(rec)
					act.hasProposeFull = true
					act.proposeDigests = up.digests
					act.proposeSigs = up.sigs
					act.proposeFullVals = up.vals
					e.queueOrFlushBotShardsLocked(up.recoveryID, rec, &act)
				}
			}
			e.mu.Unlock()
			e.execFastActions(up.recoveryID, up.dealer, up.abaID, act)
		}

	case message.APID_FAST_FWD_BOT:
		if msg.Instance < 0 {
			return
		}
		var act fastActions
		var dealer int64
		var abaID int

		e.mu.Lock()
		rec, active := e.getOrCreateRecoveryLocked(msg.Instance)
		if !active {
			e.mu.Unlock()
			return
		}
		if !rec.configured {
			if _, exists := rec.pendingBots[msg.Source]; !exists {
				rec.pendingBots[msg.Source] = msg
			}
			e.mu.Unlock()
			return
		}
		dealer = rec.dealer
		abaID = rec.abaID
		e.validateAndApplyBotLocked(msg.Instance, rec, msg, &act)
		e.mu.Unlock()

		e.execFastActions(msg.Instance, dealer, abaID, act)

	case message.APID_FAST_FWD_SHARD:
		if msg.Instance < 0 {
			return
		}
		var act fastActions
		var dealer int64
		var abaID int

		e.mu.Lock()
		rec, active := e.getOrCreateRecoveryLocked(msg.Instance)
		if !active {
			e.mu.Unlock()
			return
		}
		if !rec.configured {
			if _, exists := rec.pendingShards[msg.Source]; !exists {
				rec.pendingShards[msg.Source] = msg
			}
			e.mu.Unlock()
			return
		}
		dealer = rec.dealer
		abaID = rec.abaID
		e.validateAndApplyShardLocked(rec, msg, &act)
		e.mu.Unlock()

		e.execFastActions(msg.Instance, dealer, abaID, act)

	case message.APID_FAST_EXIT:
		if msg.Instance < 0 {
			return
		}
		var act fastActions
		var dealer int64
		var abaID int

		e.mu.Lock()
		rec, active := e.getOrCreateRecoveryLocked(msg.Instance)
		if !active {
			e.mu.Unlock()
			return
		}
		if !rec.configured {
			if len(rec.pendingExits) < e.n*2 {
				rec.pendingExits = append(rec.pendingExits, msg)
			}
			e.mu.Unlock()
			return
		}
		dealer = rec.dealer
		abaID = rec.abaID
		e.validateAndApplyExitLocked(rec, msg, &act)
		e.mu.Unlock()

		e.execFastActions(msg.Instance, dealer, abaID, act)
	}
}

// RecoverSingle runs single-slot Fast-APID p-recover for (dealer, slot).
func (e *FastAPIDEngine) RecoverSingle(ctx context.Context, slot int, dealer int64) ([]byte, bool, error) {
	recoveryID := slot*e.n + int(dealer)
	vals, isBot, err := e.RecoverBundle(ctx, recoveryID, dealer, slot, slot, recoveryID)
	if err != nil || isBot || len(vals) == 0 {
		return nil, true, err
	}
	return vals[0], false, nil
}

// RecoverBundle runs Zero-RS Fast-Path APID p-recover across contiguous slots [startSlot, endSlot] of dealer.
func (e *FastAPIDEngine) RecoverBundle(
	ctx context.Context,
	recoveryID int,
	dealer int64,
	startSlot int,
	endSlot int,
	abaInstanceID int,
) ([][]byte, bool, error) {
	if dealer < 0 || int(dealer) >= e.n || startSlot < 1 || endSlot < startSlot || recoveryID < 0 {
		return nil, true, fmt.Errorf("invalid Fast RecoverBundle parameters (id=%d, dealer=%d, [%d..%d])", recoveryID, dealer, startSlot, endSlot)
	}

	var act fastActions
	var waitGrace bool
	var graceWakeCh chan struct{}
	var progressCh chan struct{}
	var raReadyCh chan struct{}

	e.mu.Lock()
	rec, active := e.getOrCreateRecoveryLocked(recoveryID)
	if !active {
		e.mu.Unlock()
		return nil, true, fmt.Errorf("Fast APID recovery %d already pruned", recoveryID)
	}
	if rec.memoDecided {
		isBot := rec.memoIsBot
		var out [][]byte
		if !isBot {
			out = shareImmutableBytes2D(rec.memoVals)
		}
		e.mu.Unlock()
		return out, isBot, nil
	}

	if !rec.configured && !rec.configuring {
		rec.configuring = true
		localSlots, localVals, digests, sigs, allPresent := e.collectLocalBundleLocked(dealer, startSlot, endSlot)
		validator := e.bundleValidator
		var earlyRAOutputs [][]byte
		if rec.raDecided {
			earlyRAOutputs = rec.raOutputs
		}
		e.mu.Unlock()

		if allPresent && validator != nil && !validator(dealer, startSlot, endSlot, localVals) {
			allPresent = false
		}
		earlyRAValid := true
		if earlyRAOutputs != nil && validator != nil && !validator(dealer, startSlot, endSlot, earlyRAOutputs) {
			earlyRAValid = false
		}

		// Re-check once if an in-flight SEND arrived during validator execution.
		if !allPresent {
			e.mu.Lock()
			s2, v2, d2, sg2, ok2 := e.collectLocalBundleLocked(dealer, startSlot, endSlot)
			e.mu.Unlock()
			if ok2 && (validator == nil || validator(dealer, startSlot, endSlot, v2)) {
				localSlots, localVals, digests, sigs, allPresent = s2, v2, d2, sg2, true
			}
		}

		e.mu.Lock()
		rec, active = e.getOrCreateRecoveryLocked(recoveryID)
		if !active {
			e.mu.Unlock()
			return nil, true, fmt.Errorf("Fast APID recovery %d pruned during configuration", recoveryID)
		}
		rec.configured = true
		rec.dealer = dealer
		rec.startSlot = startSlot
		rec.endSlot = endSlot
		rec.abaID = abaInstanceID
		e.dealerRecoveries[dealer][recoveryID] = rec

		if allPresent {
			rec.hasLocalFull = true
			e.setFastLocalSlotsLocked(rec, localSlots)
			closeFastGraceLocked(rec)
			act.hasProposeFull = true
			act.proposeDigests = digests
			act.proposeSigs = sigs
			act.proposeFullVals = localVals
			if e.findEquivProofInRangeLocked(dealer, startSlot, endSlot) != nil {
				e.enterFastExitLocked(rec, &act)
			}
		} else {
			if e.findEquivProofInRangeLocked(dealer, startSlot, endSlot) != nil {
				e.enterFastExitLocked(rec, &act)
			} else if e.missingSlotGrace > 0 && !rec.raDecided {
				waitGrace = true
			} else if !rec.botBroadcasted {
				rec.botBroadcasted = true
				rec.botSenders[e.nodeID] = struct{}{}
				act.broadcastBot = &message.APIDMessage{
					Mtype:     message.APID_FAST_FWD_BOT,
					Instance:  recoveryID,
					Source:    e.nodeID,
					Dealer:    dealer,
					StartSlot: startSlot,
					EndSlot:   endSlot,
					IsBot:     true,
				}
				if len(rec.botSenders) >= e.q.QuorumSize() {
					e.enterFastExitLocked(rec, &act)
				}
			}
		}

		if rec.raDecided {
			if !earlyRAValid {
				rec.raInvalid = true
				e.enterFastExitLocked(rec, &act)
			} else if !rec.rabaOneSent {
				rec.rabaStarted = true
				rec.rabaOneSent = true
				act.proposeRABAOne = true
				act.proposeRABAZero = false
			}
		}

		for _, bm := range rec.pendingBots {
			var sub fastActions
			e.validateAndApplyBotLocked(recoveryID, rec, bm, &sub)
			mergeFastActions(&act, sub)
		}
		rec.pendingBots = nil

		for _, sm := range rec.pendingShards {
			var sub fastActions
			e.validateAndApplyShardLocked(rec, sm, &sub)
			mergeFastActions(&act, sub)
		}
		rec.pendingShards = nil

		for _, es := range rec.pendingEchoSigs {
			var sub fastActions
			e.applyEchoSigsLocked(rec, es.roots, es.sigs, &sub)
			mergeFastActions(&act, sub)
		}
		rec.pendingEchoSigs = nil

		for _, em := range rec.pendingExits {
			var sub fastActions
			e.validateAndApplyExitLocked(rec, em, &sub)
			mergeFastActions(&act, sub)
		}
		rec.pendingExits = nil

		if rec.graceClosed {
			waitGrace = false
		}
	}
	graceWakeCh = rec.graceWakeCh
	progressCh = rec.progressCh
	raReadyCh = rec.raReadyCh
	e.mu.Unlock()

	e.execFastActions(recoveryID, dealer, abaInstanceID, act)

	if waitGrace {
		graceDur, maxTotalDur := e.computeMissingGrace(dealer, startSlot, endSlot)
		if graceDur > 0 {
			deadline := time.Now().Add(maxTotalDur)
			timer := time.NewTimer(graceDur)
		graceLoop:
			for {
				select {
				case <-graceWakeCh:
					break graceLoop
				case <-raReadyCh:
					break graceLoop
				case <-progressCh:
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					rem := time.Until(deadline)
					if rem <= 0 {
						break graceLoop
					}
					nextWait := graceDur
					if nextWait > rem {
						nextWait = rem
					}
					timer.Reset(nextWait)
				case <-timer.C:
					break graceLoop
				case <-ctx.Done():
					timer.Stop()
					return nil, true, ctx.Err()
				}
			}
			timer.Stop()
		}

		hasEchoQuorum := e.fastRA != nil && e.fastRA.HasEchoFullQuorum(recoveryID)
		var postGraceAct fastActions
		var pullRAOnly bool
		e.mu.Lock()
		if rec2, ok := e.recoveries[recoveryID]; ok && !rec2.hasLocalFull && !rec2.botBroadcasted && !rec2.raDecided {
			if hasEchoQuorum {
				pullRAOnly = true
			} else {
				rec2.botBroadcasted = true
				rec2.botSenders[e.nodeID] = struct{}{}
				postGraceAct.broadcastBot = &message.APIDMessage{
					Mtype:     message.APID_FAST_FWD_BOT,
					Instance:  recoveryID,
					Source:    e.nodeID,
					Dealer:    dealer,
					StartSlot: startSlot,
					EndSlot:   endSlot,
					IsBot:     true,
				}
				if len(rec2.botSenders) >= e.q.QuorumSize() || e.findEquivProofInRangeLocked(dealer, startSlot, endSlot) != nil {
					e.enterFastExitLocked(rec2, &postGraceAct)
				}
			}
		}
		e.mu.Unlock()

		if pullRAOnly && e.fastRA != nil {
			e.fastRA.MarkNeedFragments(recoveryID)
		}
		e.execFastActions(recoveryID, dealer, abaInstanceID, postGraceAct)
	}

	b, err := e.raba.WaitDecide(ctx, abaInstanceID)
	if err != nil {
		return nil, true, err
	}
	if b == 0 {
		e.mu.Lock()
		rec.memoDecided = true
		rec.memoIsBot = true
		rec.perRecipientSlots = nil
		delete(e.dealerRecoveries[dealer], recoveryID)
		e.mu.Unlock()
		return nil, true, nil
	}

	select {
	case <-raReadyCh:
	case <-ctx.Done():
		return nil, true, ctx.Err()
	}

	e.mu.Lock()
	if rec.raInvalid {
		e.mu.Unlock()
		return nil, true, nil
	}
	out := shareImmutableBytes2D(rec.raOutputs)
	rec.memoDecided = true
	rec.memoIsBot = false
	rec.memoVals = out
	rec.perRecipientSlots = nil
	delete(e.dealerRecoveries[dealer], recoveryID)
	e.mu.Unlock()

	return shareImmutableBytes2D(out), false, nil
}

func (e *FastAPIDEngine) GetRecoveryRADecideMs(recoveryID int) (int64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.recoveries[recoveryID]
	if !ok || !rec.raDecided || rec.raDecideMs == 0 {
		return 0, false
	}
	return rec.raDecideMs, true
}

func (e *FastAPIDEngine) PruneDealerSlotsBefore(dealer int64, minSlot int) {
	if dealer < 0 || int(dealer) >= e.n || minSlot <= 1 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if minSlot > e.minSlotByDealer[dealer] {
		e.minSlotByDealer[dealer] = minSlot
	}
	for s := range e.dispersed[dealer] {
		if s < e.minSlotByDealer[dealer] {
			delete(e.dispersed[dealer], s)
		}
	}
	for s := range e.slotEquiv[dealer] {
		if s < e.minSlotByDealer[dealer] {
			delete(e.slotEquiv[dealer], s)
		}
	}
}

// ReleaseRecoveryPayloads drops duplicate output copies once the upper consensus loop has extracted
// committed transactions, while keeping rec.localSlots available until ClearRecoveriesBefore so late
// peers sending APID_FAST_FWD_BOT within the retention window can still receive on-demand RS shards.
func (e *FastAPIDEngine) ReleaseRecoveryPayloads(recoveryID int) {
	e.mu.Lock()
	if rec, ok := e.recoveries[recoveryID]; ok {
		rec.raOutputs = nil
		rec.memoVals = nil
		rec.perRecipientSlots = nil
	}
	e.mu.Unlock()
	if e.fastRA != nil {
		e.fastRA.ReleaseDecidedPayloads(recoveryID)
	}
}

func (e *FastAPIDEngine) clearRecoveriesBeforeLocked(minRecoveryID int) {
	if minRecoveryID <= e.minActiveRecovery {
		return
	}
	e.minActiveRecovery = minRecoveryID
	for id, rec := range e.recoveries {
		if id < e.minActiveRecovery {
			if rec != nil {
				if rec.dealer >= 0 && int(rec.dealer) < e.n {
					delete(e.dealerRecoveries[rec.dealer], id)
				}
				e.totalRetainedBytes -= rec.retainedBytes
				rec.retainedBytes = 0
			}
			delete(e.recoveries, id)
		}
	}
	if e.totalRetainedBytes < 0 {
		e.totalRetainedBytes = 0
	}
}

func (e *FastAPIDEngine) ClearRecoveriesBefore(minRecoveryID int) {
	if minRecoveryID <= 0 {
		return
	}
	e.mu.Lock()
	e.clearRecoveriesBeforeLocked(minRecoveryID)
	e.mu.Unlock()
	if e.fastRA != nil {
		e.fastRA.ClearInstancesBefore(minRecoveryID)
	}
}

// PruneRecoveriesBudgeted retains recovery help state across [minRetiKeepRecoverySteps, maxRetiKeepRecoverySteps]
// bounded by maxRetiRetainedHelpBytes, returning the highest consensus le pruned so far.
func (e *FastAPIDEngine) PruneRecoveriesBudgeted(currentLE int, step int) int {
	if step <= 0 {
		step = 1
	}
	var minRecToClear int
	var prunedLE int
	e.mu.Lock()
	hardLE := currentLE - e.maxKeepSteps*step
	softLE := currentLE - e.minKeepSteps*step
	if softLE <= 0 {
		e.mu.Unlock()
		return 0
	}
	for {
		nextLE := e.prunedRecoveryLE + step
		if nextLE <= hardLE || (nextLE <= softLE && e.totalRetainedBytes > e.maxRetainedBytes) {
			e.prunedRecoveryLE = nextLE
			minRecToClear = (nextLE + 1) * e.n
			e.clearRecoveriesBeforeLocked(minRecToClear)
			continue
		}
		break
	}
	prunedLE = e.prunedRecoveryLE
	e.mu.Unlock()

	if minRecToClear > 0 && e.fastRA != nil {
		e.fastRA.ClearInstancesBefore(minRecToClear)
	}
	return prunedLE
}
