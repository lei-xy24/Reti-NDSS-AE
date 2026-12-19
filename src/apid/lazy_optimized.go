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
	"runtime"
	"sync"
	"sync/atomic"
)

const (
	lazySigDomain = "LAZY-OPT-APID"

	minRetiKeepRecoverySteps = 32
	maxRetiKeepRecoverySteps = 512
	maxRetiRetainedHelpBytes = int64(1536) * 1024 * 1024 // 1.5 GiB byte budget for slow-peer recovery help
)

func sumDispersedSlotBytes(slots []*dispersedSlot) int64 {
	var total int64
	for _, ds := range slots {
		if ds != nil {
			total += int64(len(ds.val))
		}
	}
	return total
}

type lazyLateSendUpgradeCandidate struct {
	recoveryID int
	dealer     int64
	startSlot  int
	endSlot    int
	abaID      int
	slots      []*dispersedSlot
	vals       [][]byte
}

type pendingEchoSigBatch struct {
	roots [][]byte
	sigs  [][]byte
}

type lazyShardBuildWork struct {
	recoveryID int
	localSlots []*dispersedSlot
}

type lazyActions struct {
	broadcastHdr    *message.APIDMessage
	broadcastBot    *message.APIDMessage
	unicastShards   []unicastForward
	needBuildShards *lazyShardBuildWork
	hasProposeFull  bool
	proposeRoots    [][]byte
	proposeSigs     [][]byte
	proposeFullVals [][]byte
	proposeMySlots  []message.RASlotFragment
	hasProposeFrags bool
	proposeFrags    []message.RASlotFragment
	proposeRABAOne  bool
	proposeRABAZero bool
	broadcastExit   *message.APIDEquivProof
}

type lazyRecoveryInstance struct {
	configuring bool
	configured  bool
	dealer      int64
	startSlot   int
	endSlot     int
	abaID       int

	hasLocalFull        bool
	upgradingLateSend   bool
	buildingShards      bool
	retainedBytes       int64
	localSlots          []*dispersedSlot
	perRecipientSlots   [][]message.APIDForwardSlot // [peerIdx][slotOffset], built lazily outside mu on FORWARD-BOT
	pendingShardTargets map[int64]struct{}
	servedShards        map[int64]struct{}

	pendingHdrs     map[int64]message.APIDMessage
	pendingBots     map[int64]message.APIDMessage
	pendingShards   map[int64]message.APIDMessage
	pendingExits    []message.APIDMessage
	pendingEchoSigs []pendingEchoSigBatch

	hdrSenders   map[int64]struct{}
	botSenders   map[int64]struct{}
	shardSenders map[int64]struct{}

	raStarted   bool
	rabaStarted bool
	rabaOneSent bool
	exitSent    bool

	raDecided  bool
	raDecideMs int64
	raOutputs  [][]byte
	raReadyCh  chan struct{}

	memoDecided bool
	memoIsBot   bool
	memoVals    [][]byte
}

func newLazyRecoveryInstance() *lazyRecoveryInstance {
	return &lazyRecoveryInstance{
		pendingShardTargets: make(map[int64]struct{}),
		servedShards:        make(map[int64]struct{}),
		pendingHdrs:         make(map[int64]message.APIDMessage),
		pendingBots:         make(map[int64]message.APIDMessage),
		pendingShards:       make(map[int64]message.APIDMessage),
		hdrSenders:          make(map[int64]struct{}),
		botSenders:          make(map[int64]struct{}),
		shardSenders:        make(map[int64]struct{}),
		raReadyCh:           make(chan struct{}),
	}
}

// LazyOptimizedEngine implements Lazy-Forward + Optimistic-RA APID (reti.md Section 3.1):
// eliminates unconditional all-to-all erasure-coded shard forwarding and CT-RA ECHO shard broadcasts
// in the failure-free path, serving FORWARD-SHARD only on demand to peers that broadcast FORWARD-BOT.
type LazyOptimizedEngine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	dataProto message.ProtocolType
	ctrlProto message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	optRA     *ra.OptCTEngine
	raba      *pisa.Engine
	log       *logging.Logger

	mu                 sync.Mutex
	minActiveRecovery  int
	prunedRecoveryLE   int
	totalRetainedBytes int64
	minKeepSteps       int
	maxKeepSteps       int
	maxRetainedBytes   int64
	minSlotByDealer    []int
	dispersed          []map[int]*dispersedSlot             // [dealer][slot] -> locally received valid dispersal
	slotEquiv          []map[int]map[string][]byte          // [dealer][slot][root] -> valid ECDSA sig (bounded <= 2)
	recoveries         map[int]*lazyRecoveryInstance
	dealerRecoveries   []map[int]*lazyRecoveryInstance
	onDispersed        func(dealer int64, slot int, val []byte)
	bundleValidator    func(dealer int64, startSlot int, endSlot int, vals [][]byte) bool
}

func NewLazyOptimizedEngine(
	nodeID int64,
	n int,
	dataProto message.ProtocolType,
	ctrlProto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	optRA *ra.OptCTEngine,
	pisaRABA *pisa.Engine,
	log *logging.Logger,
) *LazyOptimizedEngine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	if ctrlProto == 0 {
		ctrlProto = dataProto
	}
	disp := make([]map[int]*dispersedSlot, n)
	equiv := make([]map[int]map[string][]byte, n)
	byDealer := make([]map[int]*lazyRecoveryInstance, n)
	for i := 0; i < n; i++ {
		disp[i] = make(map[int]*dispersedSlot)
		equiv[i] = make(map[int]map[string][]byte)
		byDealer[i] = make(map[int]*lazyRecoveryInstance)
	}
	eng := &LazyOptimizedEngine{
		nodeID:           nodeID,
		n:                n,
		q:                quorum.NewParams(n),
		dataProto:        dataProto,
		ctrlProto:        ctrlProto,
		crypto:           crypto,
		transport:        transport,
		optRA:            optRA,
		raba:             pisaRABA,
		log:              log,
		minKeepSteps:     minRetiKeepRecoverySteps,
		maxKeepSteps:     maxRetiKeepRecoverySteps,
		maxRetainedBytes: maxRetiRetainedHelpBytes,
		minSlotByDealer:  make([]int, n),
		dispersed:        disp,
		slotEquiv:        equiv,
		recoveries:       make(map[int]*lazyRecoveryInstance),
		dealerRecoveries: byDealer,
	}
	if optRA != nil {
		optRA.SetDecideHandler(eng.onOptRADecide)
		optRA.SetEchoSigObserver(eng.onOptRAEchoSigs)
	}
	return eng
}

func (e *LazyOptimizedEngine) SetRetentionBudget(minSteps int, maxSteps int, maxBytes int64) {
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

func (e *LazyOptimizedEngine) SetDispersedHandler(fn func(dealer int64, slot int, val []byte)) {
	e.mu.Lock()
	e.onDispersed = fn
	e.mu.Unlock()
}

func (e *LazyOptimizedEngine) SetBundleValidator(fn func(dealer int64, startSlot int, endSlot int, vals [][]byte) bool) {
	e.mu.Lock()
	e.bundleValidator = fn
	e.mu.Unlock()
}

func (e *LazyOptimizedEngine) getOrCreateRecoveryLocked(recoveryID int) (*lazyRecoveryInstance, bool) {
	if e.minActiveRecovery > 0 && recoveryID < e.minActiveRecovery {
		return nil, false
	}
	rec, ok := e.recoveries[recoveryID]
	if !ok {
		rec = newLazyRecoveryInstance()
		e.recoveries[recoveryID] = rec
	}
	return rec, true
}

func (e *LazyOptimizedEngine) recordEquivSigLocked(dealer int64, slot int, root []byte, sig []byte) {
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
	rKey := string(root)
	if _, exists := m[rKey]; !exists && len(m) < 2 {
		sCopy := make([]byte, len(sig))
		copy(sCopy, sig)
		m[rKey] = sCopy
	}
}

func (e *LazyOptimizedEngine) hasVerifiedSigLocked(dealer int64, slot int, root []byte, sig []byte) bool {
	if dealer < 0 || int(dealer) >= e.n {
		return false
	}
	if m, ok := e.slotEquiv[dealer][slot]; ok {
		if existing, exists := m[string(root)]; exists && bytes.Equal(existing, sig) {
			return true
		}
	}
	return false
}

func (e *LazyOptimizedEngine) findEquivProofInRangeLocked(dealer int64, startSlot int, endSlot int) *message.APIDEquivProof {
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

func (e *LazyOptimizedEngine) setLazyLocalSlotsLocked(rec *lazyRecoveryInstance, slots []*dispersedSlot) {
	if rec.retainedBytes == 0 && len(slots) > 0 {
		sz := sumDispersedSlotBytes(slots)
		rec.retainedBytes = sz
		e.totalRetainedBytes += sz
	}
	rec.localSlots = slots
}

func (e *LazyOptimizedEngine) collectLazyLocalBundleLocked(
	dealer int64,
	startSlot int,
	endSlot int,
) ([]*dispersedSlot, [][]byte, bool) {
	if dealer < 0 || int(dealer) >= e.n || endSlot < startSlot {
		return nil, nil, false
	}
	m := endSlot - startSlot + 1
	slots := make([]*dispersedSlot, m)
	vals := make([][]byte, m)
	for idx := 0; idx < m; idx++ {
		ds, ok := e.dispersed[dealer][startSlot+idx]
		if !ok || ds == nil {
			return nil, nil, false
		}
		slots[idx] = ds
		vals[idx] = ds.val
	}
	return slots, vals, true
}

func (e *LazyOptimizedEngine) encodeLazyFullBundle(
	localSlots []*dispersedSlot,
) ([]message.APIDForwardSlot, []message.RASlotFragment, [][]byte, [][]byte, bool) {
	m := len(localSlots)
	if m == 0 {
		return nil, nil, nil, nil, false
	}
	hdrSlots := make([]message.APIDForwardSlot, m)
	myRASlots := make([]message.RASlotFragment, m)
	roots := make([][]byte, m)
	sigs := make([][]byte, m)

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > m {
		workers = m
	}
	var encodeFailed atomic.Bool
	var nextSlot atomic.Int64
	var wg sync.WaitGroup
	sq := e.q.SQuorumSize()
	numN := e.n
	selfIdx := int(e.nodeID)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if encodeFailed.Load() {
					return
				}
				idx := int(nextSlot.Add(1) - 1)
				if idx >= m {
					return
				}
				ds := localSlots[idx]
				if ds == nil {
					encodeFailed.Store(true)
					return
				}
				shards, ok := ecrbc.ErasureEncoding(ds.val, sq, numN)
				if !ok {
					encodeFailed.Store(true)
					return
				}
				root, proofs := cryptolib.BuildMerkleTree(shards)
				if !bytes.Equal(root, ds.root) {
					encodeFailed.Store(true)
					return
				}
				myFrag := make([]byte, len(shards[selfIdx]))
				copy(myFrag, shards[selfIdx])
				hdrSlots[idx] = message.APIDForwardSlot{
					Root: root,
					Sig:  ds.sig,
				}
				myRASlots[idx] = message.RASlotFragment{
					Root:     root,
					Branch:   proofs[selfIdx],
					Fragment: myFrag,
					Sig:      ds.sig,
				}
				roots[idx] = root
				sigs[idx] = ds.sig
			}
		}()
	}
	wg.Wait()
	if encodeFailed.Load() {
		return nil, nil, nil, nil, false
	}
	return hdrSlots, myRASlots, roots, sigs, true
}

func (e *LazyOptimizedEngine) enterLazyExitLocked(rec *lazyRecoveryInstance, act *lazyActions) {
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

// Disperse executes p-disperse(v) for (dealer = self, slot) (reti.md Section 3.1 lines 193-196).
func (e *LazyOptimizedEngine) Disperse(slot int, val []byte) {
	if slot < 1 {
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}
	shards, ok := ecrbc.ErasureEncoding(val, e.q.SQuorumSize(), e.n)
	if !ok {
		return
	}
	root, _ := cryptolib.BuildMerkleTree(shards)
	sig := ecdsaKS.Sign(ecdsa.FormatAPIDMsg(lazySigDomain, e.nodeID, slot, root))
	if len(sig) == 0 {
		return
	}
	msg := message.APIDMessage{
		Mtype:  message.APID_LAZY_SEND,
		Epoch:  slot,
		Source: e.nodeID,
		Dealer: e.nodeID,
		Digest: root,
		Value:  val,
		Sig:    sig,
	}
	raw, err := msg.Serialize()
	if err != nil {
		return
	}
	e.transport.Broadcast(e.dataProto, raw)
}

func (e *LazyOptimizedEngine) execLazyActions(recoveryID int, dealer int64, abaID int, act lazyActions) {
	if act.needBuildShards != nil {
		work := act.needBuildShards
		perRecipient := buildLazyPerRecipientSlots(work.localSlots, e.q.SQuorumSize(), e.n)
		var post lazyActions
		e.mu.Lock()
		if rec, ok := e.recoveries[work.recoveryID]; ok {
			rec.buildingShards = false
			if perRecipient != nil && rec.perRecipientSlots == nil {
				rec.perRecipientSlots = perRecipient
			}
			if rec.perRecipientSlots != nil {
				e.queueOrFlushLazyBotShardsLocked(work.recoveryID, rec, &post)
			}
		}
		e.mu.Unlock()
		if len(post.unicastShards) > 0 {
			act.unicastShards = append(act.unicastShards, post.unicastShards...)
		}
	}

	if act.broadcastHdr != nil {
		if raw, err := act.broadcastHdr.Serialize(); err == nil {
			e.transport.Broadcast(e.ctrlProto, raw)
		}
	}
	if act.broadcastBot != nil {
		e.optRA.MarkNeedFragments(recoveryID)
		if raw, err := act.broadcastBot.Serialize(); err == nil {
			e.transport.Broadcast(e.ctrlProto, raw)
		}
	}
	if nf := len(act.unicastShards); nf > 0 {
		for _, uf := range act.unicastShards {
			if raw, err := uf.msg.Serialize(); err == nil {
				e.transport.SendTo(uf.dest, e.dataProto, raw)
			}
		}
	}
	if act.hasProposeFull {
		e.optRA.ProposeFull(recoveryID, act.proposeRoots, act.proposeSigs, act.proposeFullVals, act.proposeMySlots)
	} else if act.hasProposeFrags {
		e.optRA.ProposeFragments(recoveryID, act.proposeFrags)
	}
	if act.broadcastExit != nil {
		exitMsg := message.APIDMessage{
			Mtype:    message.APID_LAZY_EXIT,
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

func mergeLazyActions(dst *lazyActions, src lazyActions) {
	if len(src.unicastShards) > 0 {
		dst.unicastShards = append(dst.unicastShards, src.unicastShards...)
	}
	if src.needBuildShards != nil && dst.needBuildShards == nil {
		dst.needBuildShards = src.needBuildShards
	}
	if src.hasProposeFrags && !dst.hasProposeFull && !dst.hasProposeFrags {
		dst.proposeFrags = src.proposeFrags
		dst.hasProposeFrags = true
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

func (e *LazyOptimizedEngine) applyEchoSigsLocked(rec *lazyRecoveryInstance, roots [][]byte, sigs [][]byte, act *lazyActions) {
	m := rec.endSlot - rec.startSlot + 1
	if len(roots) != m || len(sigs) != m {
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}
	for idx := 0; idx < m; idx++ {
		slotNum := rec.startSlot + idx
		if len(roots[idx]) != sha256.Size || len(sigs[idx]) == 0 {
			return
		}
		if !e.hasVerifiedSigLocked(rec.dealer, slotNum, roots[idx], sigs[idx]) {
			if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(lazySigDomain, rec.dealer, slotNum, roots[idx]), sigs[idx]) {
				return
			}
		}
	}
	for idx := 0; idx < m; idx++ {
		e.recordEquivSigLocked(rec.dealer, rec.startSlot+idx, roots[idx], sigs[idx])
	}
	if e.findEquivProofInRangeLocked(rec.dealer, rec.startSlot, rec.endSlot) != nil {
		e.enterLazyExitLocked(rec, act)
	}
}

func (e *LazyOptimizedEngine) onOptRAEchoSigs(recoveryID int, roots [][]byte, sigs [][]byte) {
	var act lazyActions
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
			rec.pendingEchoSigs = append(rec.pendingEchoSigs, pendingEchoSigBatch{roots: roots, sigs: sigs})
		}
		e.mu.Unlock()
		return
	}
	dealer = rec.dealer
	abaID = rec.abaID
	e.applyEchoSigsLocked(rec, roots, sigs, &act)
	e.mu.Unlock()

	e.execLazyActions(recoveryID, dealer, abaID, act)
}

func (e *LazyOptimizedEngine) validateAndApplyHdrLocked(
	rec *lazyRecoveryInstance,
	msg message.APIDMessage,
	act *lazyActions,
) {
	if _, dup := rec.hdrSenders[msg.Source]; dup {
		return
	}
	if msg.Dealer != rec.dealer || msg.StartSlot != rec.startSlot || msg.EndSlot != rec.endSlot {
		return
	}
	m := rec.endSlot - rec.startSlot + 1
	if len(msg.Slots) != m {
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}
	for idx, sl := range msg.Slots {
		slotNum := rec.startSlot + idx
		if len(sl.Root) != sha256.Size || len(sl.Sig) == 0 {
			return
		}
		if !e.hasVerifiedSigLocked(rec.dealer, slotNum, sl.Root, sl.Sig) {
			if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(lazySigDomain, rec.dealer, slotNum, sl.Root), sl.Sig) {
				e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Lazy-APID Security] invalid ECDSA signature in FORWARD-HDR from node %d", msg.Source))
				return
			}
		}
	}
	rec.hdrSenders[msg.Source] = struct{}{}
	for idx, sl := range msg.Slots {
		e.recordEquivSigLocked(rec.dealer, rec.startSlot+idx, sl.Root, sl.Sig)
	}
	if e.findEquivProofInRangeLocked(rec.dealer, rec.startSlot, rec.endSlot) != nil {
		e.enterLazyExitLocked(rec, act)
	}
}

func buildLazyPerRecipientSlots(localSlots []*dispersedSlot, sq int, numN int) [][]message.APIDForwardSlot {
	m := len(localSlots)
	if m == 0 || numN <= 0 {
		return nil
	}
	perRecipient := make([][]message.APIDForwardSlot, numN)
	for j := 0; j < numN; j++ {
		perRecipient[j] = make([]message.APIDForwardSlot, m)
	}
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > m {
		workers = m
	}
	var failed atomic.Bool
	var nextSlot atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if failed.Load() {
					return
				}
				idx := int(nextSlot.Add(1) - 1)
				if idx >= m {
					return
				}
				ds := localSlots[idx]
				if ds == nil {
					failed.Store(true)
					return
				}
				shards, ok := ecrbc.ErasureEncoding(ds.val, sq, numN)
				if !ok {
					failed.Store(true)
					return
				}
				root, proofs := cryptolib.BuildMerkleTree(shards)
				if !bytes.Equal(root, ds.root) {
					failed.Store(true)
					return
				}
				for j := 0; j < numN; j++ {
					perRecipient[j][idx] = message.APIDForwardSlot{
						Root:     root,
						Branch:   proofs[j],
						Fragment: shards[j],
						Sig:      ds.sig,
					}
				}
			}
		}()
	}
	wg.Wait()
	if failed.Load() {
		return nil
	}
	return perRecipient
}

func (e *LazyOptimizedEngine) queueOrFlushLazyBotShardsLocked(
	recoveryID int,
	rec *lazyRecoveryInstance,
	act *lazyActions,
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
						Mtype:     message.APID_LAZY_FWD_SHARD,
						Instance:  recoveryID,
						Source:    e.nodeID,
						Dealer:    rec.dealer,
						StartSlot: rec.startSlot,
						EndSlot:   rec.endSlot,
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
		act.needBuildShards = &lazyShardBuildWork{
			recoveryID: recoveryID,
			localSlots: slotsSnap,
		}
	}
}

func (e *LazyOptimizedEngine) validateAndApplyBotLocked(
	recoveryID int,
	rec *lazyRecoveryInstance,
	msg message.APIDMessage,
	act *lazyActions,
) {
	if msg.Dealer != rec.dealer || msg.StartSlot != rec.startSlot || msg.EndSlot != rec.endSlot || !msg.IsBot {
		return
	}
	if _, dup := rec.botSenders[msg.Source]; !dup {
		rec.botSenders[msg.Source] = struct{}{}
		if len(rec.botSenders) >= e.q.QuorumSize() {
			e.enterLazyExitLocked(rec, act)
		}
	}
	// On-demand shard service (reti.md Section 3.1 line 211): build RS shards outside e.mu and send FORWARD-SHARD only to peers reporting ⊥.
	if msg.Source >= 0 && int(msg.Source) < e.n && msg.Source != e.nodeID {
		if _, served := rec.servedShards[msg.Source]; !served {
			rec.pendingShardTargets[msg.Source] = struct{}{}
			e.queueOrFlushLazyBotShardsLocked(recoveryID, rec, act)
		}
	}
}

func (e *LazyOptimizedEngine) validateAndApplyShardLocked(
	rec *lazyRecoveryInstance,
	msg message.APIDMessage,
	act *lazyActions,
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
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}
	raSlots := make([]message.RASlotFragment, m)
	for idx, sl := range msg.Slots {
		slotNum := rec.startSlot + idx
		if len(sl.Root) != sha256.Size || len(sl.Fragment) == 0 || len(sl.Sig) == 0 {
			return
		}
		if !cryptolib.VerifyMerkleProof(sl.Root, int(e.nodeID), e.n, sl.Fragment, sl.Branch) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Lazy-APID Security] invalid Merkle proof in FORWARD-SHARD from node %d", msg.Source))
			return
		}
		if !e.hasVerifiedSigLocked(rec.dealer, slotNum, sl.Root, sl.Sig) {
			if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(lazySigDomain, rec.dealer, slotNum, sl.Root), sl.Sig) {
				e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Lazy-APID Security] invalid ECDSA signature in FORWARD-SHARD from node %d", msg.Source))
				return
			}
		}
		raSlots[idx] = message.RASlotFragment{
			Root:     sl.Root,
			Branch:   sl.Branch,
			Fragment: sl.Fragment,
			Sig:      sl.Sig,
		}
	}
	rec.shardSenders[msg.Source] = struct{}{}
	for idx, sl := range msg.Slots {
		e.recordEquivSigLocked(rec.dealer, rec.startSlot+idx, sl.Root, sl.Sig)
	}
	if !rec.raStarted {
		rec.raStarted = true
		act.proposeFrags = raSlots
		act.hasProposeFrags = true
	}
	if e.findEquivProofInRangeLocked(rec.dealer, rec.startSlot, rec.endSlot) != nil {
		e.enterLazyExitLocked(rec, act)
	}
}

func (e *LazyOptimizedEngine) validateAndApplyExitLocked(
	rec *lazyRecoveryInstance,
	msg message.APIDMessage,
	act *lazyActions,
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
		if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(lazySigDomain, rec.dealer, pf.Slot, pf.Digest1), pf.Sig1) {
			return
		}
	}
	if !e.hasVerifiedSigLocked(rec.dealer, pf.Slot, pf.Digest2, pf.Sig2) {
		if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(lazySigDomain, rec.dealer, pf.Slot, pf.Digest2), pf.Sig2) {
			return
		}
	}
	e.recordEquivSigLocked(rec.dealer, pf.Slot, pf.Digest1, pf.Sig1)
	e.recordEquivSigLocked(rec.dealer, pf.Slot, pf.Digest2, pf.Sig2)
	rec.exitSent = true
	if !rec.rabaStarted {
		rec.rabaStarted = true
		act.proposeRABAZero = true
	}
}

func (e *LazyOptimizedEngine) onOptRADecide(recoveryID int, vals [][]byte) {
	var startRABAOne bool
	var abaID int

	e.mu.Lock()
	rec, active := e.getOrCreateRecoveryLocked(recoveryID)
	if !active {
		e.mu.Unlock()
		return
	}
	if !rec.raDecided {
		rec.raOutputs = shareImmutableBytes2D(vals)
		rec.raDecided = true
		rec.raDecideMs = utils.MakeTimestamp()
		close(rec.raReadyCh)
	}
	if rec.configured && !rec.rabaOneSent {
		rec.rabaStarted = true
		rec.rabaOneSent = true
		abaID = rec.abaID
		startRABAOne = true
	}
	e.mu.Unlock()

	if startRABAOne {
		e.raba.StartFromRoundZero(abaID, 1)
	}
}

func (e *LazyOptimizedEngine) HandleMsg(raw []byte) {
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
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid Lazy-APID MAC from node %d", msg.Source))
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}

	switch msg.Mtype {
	case message.APID_LAZY_SEND:
		if msg.Source != msg.Dealer || msg.Epoch < 1 || len(msg.Digest) != sha256.Size {
			return
		}
		if !ecdsaKS.Verify(msg.Dealer, ecdsa.FormatAPIDMsg(lazySigDomain, msg.Dealer, msg.Epoch, msg.Digest), msg.Sig) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Lazy-APID Security] invalid dealer ECDSA signature in SEND from node %d", msg.Source))
			return
		}
		root := capImmutableBytes(msg.Digest)
		valImm := capImmutableBytes(msg.Value)
		sigImm := capImmutableBytes(msg.Sig)

		var firstDispersal bool
		var cb func(int64, int, []byte)
		var cbVal []byte
		var validator func(int64, int, int, [][]byte) bool
		var equivActions []struct {
			recID int
			abaID int
			act   lazyActions
		}
		var upgrades []lazyLateSendUpgradeCandidate

		e.mu.Lock()
		if msg.Epoch < e.minSlotByDealer[msg.Dealer] {
			e.mu.Unlock()
			return
		}
		e.recordEquivSigLocked(msg.Dealer, msg.Epoch, root, sigImm)
		if _, exists := e.dispersed[msg.Dealer][msg.Epoch]; !exists {
			e.dispersed[msg.Dealer][msg.Epoch] = &dispersedSlot{
				val:  valImm,
				root: root,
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
			if e.findEquivProofInRangeLocked(msg.Dealer, rec.startSlot, rec.endSlot) != nil {
				var eqAct lazyActions
				e.enterLazyExitLocked(rec, &eqAct)
				equivActions = append(equivActions, struct {
					recID int
					abaID int
					act   lazyActions
				}{recID: recID, abaID: rec.abaID, act: eqAct})
			}
			if !rec.hasLocalFull && !rec.upgradingLateSend && !rec.raDecided {
				if slots, vals, complete := e.collectLazyLocalBundleLocked(msg.Dealer, rec.startSlot, rec.endSlot); complete {
					rec.upgradingLateSend = true
					upgrades = append(upgrades, lazyLateSendUpgradeCandidate{
						recoveryID: recID,
						dealer:     msg.Dealer,
						startSlot:  rec.startSlot,
						endSlot:    rec.endSlot,
						abaID:      rec.abaID,
						slots:      slots,
						vals:       vals,
					})
				}
			}
		}
		e.mu.Unlock()

		if firstDispersal && cb != nil {
			cb(msg.Dealer, msg.Epoch, cbVal)
		}
		for _, eq := range equivActions {
			e.execLazyActions(eq.recID, msg.Dealer, eq.abaID, eq.act)
		}
		for _, up := range upgrades {
			valid := true
			if validator != nil && !validator(up.dealer, up.startSlot, up.endSlot, up.vals) {
				valid = false
			}
			var hdrSlots []message.APIDForwardSlot
			var myRASlots []message.RASlotFragment
			var roots, sigs [][]byte
			encodeOK := false
			if valid {
				hdrSlots, myRASlots, roots, sigs, encodeOK = e.encodeLazyFullBundle(up.slots)
			}
			var act lazyActions
			e.mu.Lock()
			if rec, ok := e.recoveries[up.recoveryID]; ok {
				rec.upgradingLateSend = false
				if valid && encodeOK && !rec.hasLocalFull {
					rec.hasLocalFull = true
					e.setLazyLocalSlotsLocked(rec, up.slots)
					rec.hdrSenders[e.nodeID] = struct{}{}
					rec.raStarted = true
					act.broadcastHdr = &message.APIDMessage{
						Mtype:     message.APID_LAZY_FWD_HDR,
						Instance:  up.recoveryID,
						Source:    e.nodeID,
						Dealer:    up.dealer,
						StartSlot: up.startSlot,
						EndSlot:   up.endSlot,
						Slots:     hdrSlots,
					}
					act.hasProposeFull = true
					act.proposeRoots = roots
					act.proposeSigs = sigs
					act.proposeFullVals = up.vals
					act.proposeMySlots = myRASlots
					e.queueOrFlushLazyBotShardsLocked(up.recoveryID, rec, &act)
				}
			}
			e.mu.Unlock()
			e.execLazyActions(up.recoveryID, up.dealer, up.abaID, act)
		}

	case message.APID_LAZY_FWD_HDR:
		if msg.Instance < 0 {
			return
		}
		var act lazyActions
		var dealer int64
		var abaID int

		e.mu.Lock()
		rec, active := e.getOrCreateRecoveryLocked(msg.Instance)
		if !active {
			e.mu.Unlock()
			return
		}
		if !rec.configured {
			if _, exists := rec.pendingHdrs[msg.Source]; !exists {
				rec.pendingHdrs[msg.Source] = msg
			}
			e.mu.Unlock()
			return
		}
		dealer = rec.dealer
		abaID = rec.abaID
		e.validateAndApplyHdrLocked(rec, msg, &act)
		e.mu.Unlock()

		e.execLazyActions(msg.Instance, dealer, abaID, act)

	case message.APID_LAZY_FWD_BOT:
		if msg.Instance < 0 {
			return
		}
		var act lazyActions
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

		e.execLazyActions(msg.Instance, dealer, abaID, act)

	case message.APID_LAZY_FWD_SHARD:
		if msg.Instance < 0 {
			return
		}
		var act lazyActions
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

		e.execLazyActions(msg.Instance, dealer, abaID, act)

	case message.APID_LAZY_EXIT:
		if msg.Instance < 0 {
			return
		}
		var act lazyActions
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

		e.execLazyActions(msg.Instance, dealer, abaID, act)
	}
}

// RecoverSingle runs single-slot Lazy-Forward APID p-recover for (dealer, slot).
func (e *LazyOptimizedEngine) RecoverSingle(ctx context.Context, slot int, dealer int64) ([]byte, bool, error) {
	recoveryID := slot*e.n + int(dealer)
	vals, isBot, err := e.RecoverBundle(ctx, recoveryID, dealer, slot, slot, recoveryID)
	if err != nil || isBot || len(vals) == 0 {
		return nil, true, err
	}
	return vals[0], false, nil
}

// RecoverBundle runs Lazy-Forward + Optimistic-RA APID p-recover across contiguous slots [startSlot, endSlot] of dealer.
func (e *LazyOptimizedEngine) RecoverBundle(
	ctx context.Context,
	recoveryID int,
	dealer int64,
	startSlot int,
	endSlot int,
	abaInstanceID int,
) ([][]byte, bool, error) {
	if dealer < 0 || int(dealer) >= e.n || startSlot < 1 || endSlot < startSlot || recoveryID < 0 {
		return nil, true, fmt.Errorf("invalid Lazy RecoverBundle parameters (id=%d, dealer=%d, [%d..%d])", recoveryID, dealer, startSlot, endSlot)
	}

	var act lazyActions

	e.mu.Lock()
	rec, active := e.getOrCreateRecoveryLocked(recoveryID)
	if !active {
		e.mu.Unlock()
		return nil, true, fmt.Errorf("Lazy APID recovery %d already pruned", recoveryID)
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
		m := endSlot - startSlot + 1
		localSlots := make([]*dispersedSlot, m)
		localVals := make([][]byte, m)
		allPresent := true
		for idx := 0; idx < m; idx++ {
			ds, ok := e.dispersed[dealer][startSlot+idx]
			if !ok || ds == nil {
				allPresent = false
				break
			}
			localSlots[idx] = ds
			localVals[idx] = ds.val
		}
		validator := e.bundleValidator
		e.mu.Unlock()

		if allPresent && validator != nil {
			if !validator(dealer, startSlot, endSlot, localVals) {
				allPresent = false
			}
		}

		var hdrSlots []message.APIDForwardSlot
		var myRASlots []message.RASlotFragment
		var roots [][]byte
		var sigs [][]byte
		encodeOK := false
		if allPresent {
			hdrSlots, myRASlots, roots, sigs, encodeOK = e.encodeLazyFullBundle(localSlots)
			if !encodeOK {
				allPresent = false
			}
		}

		e.mu.Lock()
		rec, active = e.getOrCreateRecoveryLocked(recoveryID)
		if !active {
			e.mu.Unlock()
			return nil, true, fmt.Errorf("Lazy APID recovery %d pruned during configuration", recoveryID)
		}
		rec.configured = true
		rec.dealer = dealer
		rec.startSlot = startSlot
		rec.endSlot = endSlot
		rec.abaID = abaInstanceID
		e.dealerRecoveries[dealer][recoveryID] = rec

		if allPresent && encodeOK {
			rec.hasLocalFull = true
			e.setLazyLocalSlotsLocked(rec, localSlots)
			rec.hdrSenders[e.nodeID] = struct{}{}
			rec.raStarted = true
			act.broadcastHdr = &message.APIDMessage{
				Mtype:     message.APID_LAZY_FWD_HDR,
				Instance:  recoveryID,
				Source:    e.nodeID,
				Dealer:    dealer,
				StartSlot: startSlot,
				EndSlot:   endSlot,
				Slots:     hdrSlots,
			}
			act.hasProposeFull = true
			act.proposeRoots = roots
			act.proposeSigs = sigs
			act.proposeFullVals = localVals
			act.proposeMySlots = myRASlots
			if e.findEquivProofInRangeLocked(dealer, startSlot, endSlot) != nil {
				e.enterLazyExitLocked(rec, &act)
			}
		} else {
			rec.botSenders[e.nodeID] = struct{}{}
			act.broadcastBot = &message.APIDMessage{
				Mtype:     message.APID_LAZY_FWD_BOT,
				Instance:  recoveryID,
				Source:    e.nodeID,
				Dealer:    dealer,
				StartSlot: startSlot,
				EndSlot:   endSlot,
				IsBot:     true,
			}
			if len(rec.botSenders) >= e.q.QuorumSize() || e.findEquivProofInRangeLocked(dealer, startSlot, endSlot) != nil {
				e.enterLazyExitLocked(rec, &act)
			}
		}

		if rec.raDecided && !rec.rabaOneSent {
			rec.rabaStarted = true
			rec.rabaOneSent = true
			act.proposeRABAOne = true
			act.proposeRABAZero = false
		}

		for _, hm := range rec.pendingHdrs {
			var sub lazyActions
			e.validateAndApplyHdrLocked(rec, hm, &sub)
			mergeLazyActions(&act, sub)
		}
		rec.pendingHdrs = nil

		for _, bm := range rec.pendingBots {
			var sub lazyActions
			e.validateAndApplyBotLocked(recoveryID, rec, bm, &sub)
			mergeLazyActions(&act, sub)
		}
		rec.pendingBots = nil

		for _, sm := range rec.pendingShards {
			var sub lazyActions
			e.validateAndApplyShardLocked(rec, sm, &sub)
			mergeLazyActions(&act, sub)
		}
		rec.pendingShards = nil

		for _, es := range rec.pendingEchoSigs {
			var sub lazyActions
			e.applyEchoSigsLocked(rec, es.roots, es.sigs, &sub)
			mergeLazyActions(&act, sub)
		}
		rec.pendingEchoSigs = nil

		for _, em := range rec.pendingExits {
			var sub lazyActions
			e.validateAndApplyExitLocked(rec, em, &sub)
			mergeLazyActions(&act, sub)
		}
		rec.pendingExits = nil
	}
	raReadyCh := rec.raReadyCh
	e.mu.Unlock()

	e.execLazyActions(recoveryID, dealer, abaInstanceID, act)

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
	out := shareImmutableBytes2D(rec.raOutputs)
	rec.memoDecided = true
	rec.memoIsBot = false
	rec.memoVals = out
	rec.perRecipientSlots = nil
	delete(e.dealerRecoveries[dealer], recoveryID)
	e.mu.Unlock()

	return shareImmutableBytes2D(out), false, nil
}

func (e *LazyOptimizedEngine) GetRecoveryRADecideMs(recoveryID int) (int64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.recoveries[recoveryID]
	if !ok || !rec.raDecided || rec.raDecideMs == 0 {
		return 0, false
	}
	return rec.raDecideMs, true
}

func (e *LazyOptimizedEngine) PruneDealerSlotsBefore(dealer int64, minSlot int) {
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

func (e *LazyOptimizedEngine) ReleaseRecoveryPayloads(recoveryID int) {
	e.mu.Lock()
	if rec, ok := e.recoveries[recoveryID]; ok {
		rec.raOutputs = nil
		rec.memoVals = nil
		rec.perRecipientSlots = nil
	}
	e.mu.Unlock()
	if e.optRA != nil {
		e.optRA.ReleaseDecidedPayloads(recoveryID)
	}
}

func (e *LazyOptimizedEngine) clearRecoveriesBeforeLocked(minRecoveryID int) {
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

func (e *LazyOptimizedEngine) ClearRecoveriesBefore(minRecoveryID int) {
	if minRecoveryID <= 0 {
		return
	}
	e.mu.Lock()
	e.clearRecoveriesBeforeLocked(minRecoveryID)
	e.mu.Unlock()
	if e.optRA != nil {
		e.optRA.ClearInstancesBefore(minRecoveryID)
	}
}

// PruneRecoveriesBudgeted retains recovery help state across [minRetiKeepRecoverySteps, maxRetiKeepRecoverySteps]
// bounded by maxRetiRetainedHelpBytes, returning the highest consensus le pruned so far.
func (e *LazyOptimizedEngine) PruneRecoveriesBudgeted(currentLE int, step int) int {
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

	if minRecToClear > 0 && e.optRA != nil {
		e.optRA.ClearInstancesBefore(minRecToClear)
	}
	return prunedLE
}
