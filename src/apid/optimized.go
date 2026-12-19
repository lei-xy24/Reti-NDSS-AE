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
	"sort"
	"sync"
	"sync/atomic"
)

const optSigDomain = "OPT-APID"

type dispersedSlot struct {
	val  []byte
	root []byte
	sig  []byte
}

type unicastForward struct {
	dest int64
	msg  message.APIDMessage
}

type optActions struct {
	unicastForwards []unicastForward
	broadcastBot    *message.APIDMessage
	proposeRA       []message.RASlotFragment
	hasProposeRA    bool
	proposeRABAOne  bool
	proposeRABAZero bool
	broadcastExit   *message.APIDEquivProof
}

type optRecoveryInstance struct {
	configuring bool
	configured  bool
	dealer      int64
	startSlot  int
	endSlot    int
	abaID      int

	pendingForwards map[int64]message.APIDMessage
	pendingExits    []message.APIDMessage
	forwardSenders  map[int64]struct{}
	botCount        int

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

func newOptRecoveryInstance() *optRecoveryInstance {
	return &optRecoveryInstance{
		pendingForwards: make(map[int64]message.APIDMessage),
		forwardSenders:  make(map[int64]struct{}),
		raReadyCh:       make(chan struct{}),
	}
}

// OptimizedEngine implements Figure 6 of Reti (Communication-Efficient APID with 3-step coin-free RABA fast path)
// and supports Figure 8 multi-slot [W[k], le] chain bundle recovery (Way A).
type OptimizedEngine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	proto     message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	ctRA      *ra.CTEngine
	raba      *pisa.Engine
	log       *logging.Logger

	mu                 sync.Mutex
	minActiveRecovery  int
	minSlotByDealer    []int
	dispersed          []map[int]*dispersedSlot   // [dealer][slot] -> locally received valid dispersal
	slotEquiv          []map[int]map[string][]byte // [dealer][slot][root] -> valid ECDSA sig (bounded <= 2)
	recoveries         map[int]*optRecoveryInstance
	onDispersed        func(dealer int64, slot int, val []byte)
	bundleValidator    func(dealer int64, startSlot int, endSlot int, vals [][]byte) bool
}

func NewOptimizedEngine(
	nodeID int64,
	n int,
	proto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	ctRA *ra.CTEngine,
	pisaRABA *pisa.Engine,
	log *logging.Logger,
) *OptimizedEngine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	disp := make([]map[int]*dispersedSlot, n)
	equiv := make([]map[int]map[string][]byte, n)
	for i := 0; i < n; i++ {
		disp[i] = make(map[int]*dispersedSlot)
		equiv[i] = make(map[int]map[string][]byte)
	}
	eng := &OptimizedEngine{
		nodeID:          nodeID,
		n:               n,
		q:               quorum.NewParams(n),
		proto:           proto,
		crypto:          crypto,
		transport:       transport,
		ctRA:            ctRA,
		raba:            pisaRABA,
		log:             log,
		minSlotByDealer: make([]int, n),
		dispersed:       disp,
		slotEquiv:       equiv,
		recoveries:      make(map[int]*optRecoveryInstance),
	}
	if ctRA != nil {
		ctRA.SetDecideHandler(eng.onCTRADecide)
	}
	return eng
}

// SetDispersedHandler registers a callback invoked once per (dealer, slot) when a valid SEND arrives.
func (e *OptimizedEngine) SetDispersedHandler(fn func(dealer int64, slot int, val []byte)) {
	e.mu.Lock()
	e.onDispersed = fn
	e.mu.Unlock()
}

// SetBundleValidator registers an optional predicate applied to locally stored V_{dealer, startSlot..endSlot}
// before constructing V' in p-recover (used by Reti-BFT Fig. 8 lines 205-209).
func (e *OptimizedEngine) SetBundleValidator(fn func(dealer int64, startSlot int, endSlot int, vals [][]byte) bool) {
	e.mu.Lock()
	e.bundleValidator = fn
	e.mu.Unlock()
}

func (e *OptimizedEngine) getOrCreateRecoveryLocked(recoveryID int) (*optRecoveryInstance, bool) {
	if e.minActiveRecovery > 0 && recoveryID < e.minActiveRecovery {
		return nil, false
	}
	rec, ok := e.recoveries[recoveryID]
	if !ok {
		rec = newOptRecoveryInstance()
		e.recoveries[recoveryID] = rec
	}
	return rec, true
}

func (e *OptimizedEngine) recordEquivSigLocked(dealer int64, slot int, root []byte, sig []byte) {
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

func (e *OptimizedEngine) hasVerifiedSigLocked(dealer int64, slot int, root []byte, sig []byte) bool {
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

func extractEquivProofLocked(slot int, m map[string][]byte) *message.APIDEquivProof {
	if len(m) < 2 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sig1 := make([]byte, len(m[keys[0]]))
	copy(sig1, m[keys[0]])
	sig2 := make([]byte, len(m[keys[1]]))
	copy(sig2, m[keys[1]])
	return &message.APIDEquivProof{
		Slot:    slot,
		Digest1: []byte(keys[0]),
		Sig1:    sig1,
		Digest2: []byte(keys[1]),
		Sig2:    sig2,
	}
}

func (e *OptimizedEngine) findEquivProofInRangeLocked(dealer int64, startSlot int, endSlot int) *message.APIDEquivProof {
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

func (e *OptimizedEngine) enterOptExitLocked(rec *optRecoveryInstance, act *optActions) {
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

func capImmutableBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return b[:len(b):len(b)]
}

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

func slotsMatchImmutableVals(slots []*dispersedSlot, vals [][]byte) bool {
	if len(slots) == 0 || len(slots) != len(vals) {
		return false
	}
	for i, ds := range slots {
		if ds == nil || len(ds.val) != len(vals[i]) {
			return false
		}
		if len(ds.val) > 0 && &ds.val[0] != &vals[i][0] {
			return false
		}
	}
	return true
}

// Disperse executes p-disperse(v) for (dealer = self, slot) (Reti Fig. 6 lines 100-103).
func (e *OptimizedEngine) Disperse(slot int, val []byte) {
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
	sig := ecdsaKS.Sign(ecdsa.FormatAPIDMsg(optSigDomain, e.nodeID, slot, root))
	if len(sig) == 0 {
		return
	}
	msg := message.APIDMessage{
		Mtype:  message.APID_OPT_SEND,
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
	e.transport.Broadcast(e.proto, raw)
}

func (e *OptimizedEngine) execOptActions(recoveryID int, dealer int64, abaID int, act optActions) {
	if nf := len(act.unicastForwards); nf > 0 {
		workers := runtime.GOMAXPROCS(0)
		if workers < 1 {
			workers = 1
		}
		if nf <= 2 || workers == 1 {
			for _, uf := range act.unicastForwards {
				if raw, err := uf.msg.Serialize(); err == nil {
					e.transport.SendTo(uf.dest, e.proto, raw)
				}
			}
		} else {
			if workers > nf {
				workers = nf
			}
			var nextIdx atomic.Int64
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						i := int(nextIdx.Add(1) - 1)
						if i >= nf {
							return
						}
						uf := act.unicastForwards[i]
						if raw, err := uf.msg.Serialize(); err == nil {
							e.transport.SendTo(uf.dest, e.proto, raw)
						}
					}
				}()
			}
			wg.Wait()
		}
	}
	if act.broadcastBot != nil {
		if raw, err := act.broadcastBot.Serialize(); err == nil {
			e.transport.Broadcast(e.proto, raw)
		}
	}
	if act.hasProposeRA {
		e.ctRA.ProposeSlots(recoveryID, act.proposeRA)
	}
	if act.broadcastExit != nil {
		exitMsg := message.APIDMessage{
			Mtype:    message.APID_OPT_EXIT,
			Instance: recoveryID,
			Source:   e.nodeID,
			Dealer:   dealer,
			Proof:    act.broadcastExit,
		}
		if raw, err := exitMsg.Serialize(); err == nil {
			e.transport.Broadcast(e.proto, raw)
		}
	}
	if act.proposeRABAOne {
		e.raba.StartFromRoundZero(abaID, 1)
	} else if act.proposeRABAZero {
		e.raba.StartFromRoundZero(abaID, 0)
	}
}

func mergeOptActions(dst *optActions, src optActions) {
	if src.hasProposeRA && !dst.hasProposeRA {
		dst.proposeRA = src.proposeRA
		dst.hasProposeRA = true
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

func (e *OptimizedEngine) validateAndApplyForwardLocked(
	recoveryID int,
	rec *optRecoveryInstance,
	msg message.APIDMessage,
	act *optActions,
) {
	if _, dup := rec.forwardSenders[msg.Source]; dup {
		return
	}
	if msg.Dealer != rec.dealer || msg.StartSlot != rec.startSlot || msg.EndSlot != rec.endSlot {
		return
	}
	if msg.IsBot {
		rec.forwardSenders[msg.Source] = struct{}{}
		rec.botCount++
		if rec.botCount >= e.q.QuorumSize() {
			e.enterOptExitLocked(rec, act)
		}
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
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Opt-APID Security] invalid Merkle proof in FORWARD from node %d", msg.Source))
			return
		}
		// Fast-path signature elision: skip ECDSA Verify if (dealer, slotNum, sl.Root, sl.Sig) was already verified on SEND/earlier FORWARD.
		if !e.hasVerifiedSigLocked(rec.dealer, slotNum, sl.Root, sl.Sig) {
			if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(optSigDomain, rec.dealer, slotNum, sl.Root), sl.Sig) {
				e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Opt-APID Security] invalid ECDSA signature in FORWARD from node %d", msg.Source))
				return
			}
		}
		raSlots[idx] = message.RASlotFragment{
			Root:     sl.Root,
			Branch:   sl.Branch,
			Fragment: sl.Fragment,
		}
	}

	// Valid FORWARD from msg.Source -> commit sender dedup and run Collect (Reti Fig. 6 lines 135-138).
	rec.forwardSenders[msg.Source] = struct{}{}
	for idx, sl := range msg.Slots {
		e.recordEquivSigLocked(rec.dealer, rec.startSlot+idx, sl.Root, sl.Sig)
	}
	if !rec.raStarted {
		rec.raStarted = true
		act.proposeRA = raSlots
		act.hasProposeRA = true
	}
	if e.findEquivProofInRangeLocked(rec.dealer, rec.startSlot, rec.endSlot) != nil {
		e.enterOptExitLocked(rec, act)
	}
}

func (e *OptimizedEngine) validateAndApplyExitLocked(
	rec *optRecoveryInstance,
	msg message.APIDMessage,
	act *optActions,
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
		if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(optSigDomain, rec.dealer, pf.Slot, pf.Digest1), pf.Sig1) {
			return
		}
	}
	if !e.hasVerifiedSigLocked(rec.dealer, pf.Slot, pf.Digest2, pf.Sig2) {
		if !ecdsaKS.Verify(rec.dealer, ecdsa.FormatAPIDMsg(optSigDomain, rec.dealer, pf.Slot, pf.Digest2), pf.Sig2) {
			return
		}
	}
	e.recordEquivSigLocked(rec.dealer, pf.Slot, pf.Digest1, pf.Sig1)
	e.recordEquivSigLocked(rec.dealer, pf.Slot, pf.Digest2, pf.Sig2)
	rec.exitSent = true // Peer already broadcast EXIT; no need to re-broadcast.
	if !rec.rabaStarted {
		rec.rabaStarted = true
		act.proposeRABAZero = true
	}
}

func (e *OptimizedEngine) onCTRADecide(recoveryID int, vals [][]byte) {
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
	// Reti Fig. 6 lines 118-120: Upon v is r-decided in RA_s: if RABA_s not started -> raba-propose 1; else -> raba-repropose 1.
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

func (e *OptimizedEngine) HandleMsg(raw []byte) {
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
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid Opt-APID MAC from node %d", msg.Source))
		return
	}
	ecdsaKS := e.crypto.ECDSA()
	if ecdsaKS == nil {
		return
	}

	switch msg.Mtype {
	case message.APID_OPT_SEND:
		if msg.Source != msg.Dealer || msg.Epoch < 1 || len(msg.Digest) != sha256.Size {
			return
		}
		if !ecdsaKS.Verify(msg.Dealer, ecdsa.FormatAPIDMsg(optSigDomain, msg.Dealer, msg.Epoch, msg.Digest), msg.Sig) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Opt-APID Security] invalid dealer ECDSA signature in SEND from node %d", msg.Source))
			return
		}
		// Defer Reed-Solomon encoding & Merkle root verification of msg.Value until this dealer is actually
		// selected in RecoverBundle (eliminating n-1 out of n redundant receiver RS encodings per epoch!).
		root := capImmutableBytes(msg.Digest)
		valImm := capImmutableBytes(msg.Value)
		sigImm := capImmutableBytes(msg.Sig)

		var firstDispersal bool
		var cb func(int64, int, []byte)
		var cbVal []byte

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
		e.mu.Unlock()

		if firstDispersal && cb != nil {
			cb(msg.Dealer, msg.Epoch, cbVal)
		}

	case message.APID_OPT_FORWARD:
		if msg.Instance < 0 {
			return
		}
		var act optActions
		var dealer int64
		var abaID int

		e.mu.Lock()
		rec, active := e.getOrCreateRecoveryLocked(msg.Instance)
		if !active {
			e.mu.Unlock()
			return
		}
		if !rec.configured {
			if _, exists := rec.pendingForwards[msg.Source]; !exists {
				rec.pendingForwards[msg.Source] = msg
			}
			e.mu.Unlock()
			return
		}
		dealer = rec.dealer
		abaID = rec.abaID
		e.validateAndApplyForwardLocked(msg.Instance, rec, msg, &act)
		e.mu.Unlock()

		e.execOptActions(msg.Instance, dealer, abaID, act)

	case message.APID_OPT_EXIT:
		if msg.Instance < 0 {
			return
		}
		var act optActions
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

		e.execOptActions(msg.Instance, dealer, abaID, act)
	}
}

// RecoverSingle runs single-slot Optimized APID p-recover for (dealer, slot) (Reti Fig. 6).
func (e *OptimizedEngine) RecoverSingle(ctx context.Context, slot int, dealer int64) ([]byte, bool, error) {
	recoveryID := slot*e.n + int(dealer)
	vals, isBot, err := e.RecoverBundle(ctx, recoveryID, dealer, slot, slot, recoveryID)
	if err != nil || isBot || len(vals) == 0 {
		return nil, true, err
	}
	return vals[0], false, nil
}

// RecoverBundle runs Optimized APID p-recover across contiguous slots [startSlot, endSlot] of dealer (Reti Fig. 6 & Fig. 8 Way A).
func (e *OptimizedEngine) RecoverBundle(
	ctx context.Context,
	recoveryID int,
	dealer int64,
	startSlot int,
	endSlot int,
	abaInstanceID int,
) ([][]byte, bool, error) {
	if dealer < 0 || int(dealer) >= e.n || startSlot < 1 || endSlot < startSlot || recoveryID < 0 {
		return nil, true, fmt.Errorf("invalid RecoverBundle parameters (id=%d, dealer=%d, [%d..%d])", recoveryID, dealer, startSlot, endSlot)
	}

	var act optActions

	e.mu.Lock()
	rec, active := e.getOrCreateRecoveryLocked(recoveryID)
	if !active {
		e.mu.Unlock()
		return nil, true, fmt.Errorf("Optimized APID recovery %d already pruned", recoveryID)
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

		// Run bundle validation, Reed-Solomon encoding, and Merkle tree construction outside e.mu!
		if allPresent && validator != nil {
			if !validator(dealer, startSlot, endSlot, localVals) {
				allPresent = false
			}
		}

		var perRecipient [][]message.APIDForwardSlot
		var myRASlots []message.RASlotFragment
		encodeOK := false
		if allPresent {
			perRecipient = make([][]message.APIDForwardSlot, e.n)
			for j := 0; j < e.n; j++ {
				perRecipient[j] = make([]message.APIDForwardSlot, m)
			}
			myRASlots = make([]message.RASlotFragment, m)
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
						for j := 0; j < numN; j++ {
							perRecipient[j][idx] = message.APIDForwardSlot{
								Root:     root,
								Branch:   proofs[j],
								Fragment: shards[j],
								Sig:      ds.sig,
							}
						}
						myRASlots[idx] = message.RASlotFragment{
							Root:     root,
							Branch:   proofs[selfIdx],
							Fragment: shards[selfIdx],
						}
					}
				}()
			}
			wg.Wait()
			encodeOK = !encodeFailed.Load()
			if !encodeOK {
				allPresent = false
			}
		}

		e.mu.Lock()
		rec, active = e.getOrCreateRecoveryLocked(recoveryID)
		if !active {
			e.mu.Unlock()
			return nil, true, fmt.Errorf("Optimized APID recovery %d pruned during configuration", recoveryID)
		}
		rec.configured = true
		rec.dealer = dealer
		rec.startSlot = startSlot
		rec.endSlot = endSlot
		rec.abaID = abaInstanceID

		if allPresent && encodeOK {
			for j := 0; j < e.n; j++ {
				if int64(j) == e.nodeID {
					continue
				}
				act.unicastForwards = append(act.unicastForwards, unicastForward{
					dest: int64(j),
					msg: message.APIDMessage{
						Mtype:     message.APID_OPT_FORWARD,
						Instance:  recoveryID,
						Source:    e.nodeID,
						Dealer:    dealer,
						StartSlot: startSlot,
						EndSlot:   endSlot,
						IsBot:     false,
						Slots:     perRecipient[j],
					},
				})
			}
			rec.forwardSenders[e.nodeID] = struct{}{}
			rec.raStarted = true
			act.proposeRA = myRASlots
			act.hasProposeRA = true
			if e.findEquivProofInRangeLocked(dealer, startSlot, endSlot) != nil {
				e.enterOptExitLocked(rec, &act)
			}
		} else {
			rec.forwardSenders[e.nodeID] = struct{}{}
			rec.botCount++
			act.broadcastBot = &message.APIDMessage{
				Mtype:     message.APID_OPT_FORWARD,
				Instance:  recoveryID,
				Source:    e.nodeID,
				Dealer:    dealer,
				StartSlot: startSlot,
				EndSlot:   endSlot,
				IsBot:     true,
			}
			if rec.botCount >= e.q.QuorumSize() || e.findEquivProofInRangeLocked(dealer, startSlot, endSlot) != nil {
				e.enterOptExitLocked(rec, &act)
			}
		}

		// If CT-RA already finished before local RecoverBundle ran, trigger RABA 1 immediately.
		if rec.raDecided && !rec.rabaOneSent {
			rec.rabaStarted = true
			rec.rabaOneSent = true
			act.proposeRABAOne = true
			act.proposeRABAZero = false
		}

		// Replay early peer FORWARD & EXIT messages buffered prior to configuration.
		for _, pm := range rec.pendingForwards {
			var subAct optActions
			e.validateAndApplyForwardLocked(recoveryID, rec, pm, &subAct)
			mergeOptActions(&act, subAct)
		}
		rec.pendingForwards = nil

		for _, em := range rec.pendingExits {
			var subAct optActions
			e.validateAndApplyExitLocked(rec, em, &subAct)
			mergeOptActions(&act, subAct)
		}
		rec.pendingExits = nil
	}
	raReadyCh := rec.raReadyCh
	e.mu.Unlock()

	e.execOptActions(recoveryID, dealer, abaInstanceID, act)

	b, err := e.raba.WaitDecide(ctx, abaInstanceID)
	if err != nil {
		return nil, true, err
	}
	if b == 0 {
		e.mu.Lock()
		rec.memoDecided = true
		rec.memoIsBot = true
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
	e.mu.Unlock()

	return shareImmutableBytes2D(out), false, nil
}

// GetRecoveryRADecideMs returns the wall-clock timestamp (ms) when CT-RA r-decided for recoveryID.
func (e *OptimizedEngine) GetRecoveryRADecideMs(recoveryID int) (int64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok := e.recoveries[recoveryID]
	if !ok || !rec.raDecided || rec.raDecideMs == 0 {
		return 0, false
	}
	return rec.raDecideMs, true
}

// PruneDealerSlotsBefore garbage-collects dispersed values and equivocation caches for dealer slots < minSlot.
func (e *OptimizedEngine) PruneDealerSlotsBefore(dealer int64, minSlot int) {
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

// ClearRecoveriesBefore garbage-collects recovery session metadata and underlying CT-RA instances < minRecoveryID.
func (e *OptimizedEngine) ClearRecoveriesBefore(minRecoveryID int) {
	if minRecoveryID <= 0 {
		return
	}
	e.mu.Lock()
	if minRecoveryID > e.minActiveRecovery {
		e.minActiveRecovery = minRecoveryID
	}
	for id := range e.recoveries {
		if id < e.minActiveRecovery {
			delete(e.recoveries, id)
		}
	}
	e.mu.Unlock()
	if e.ctRA != nil {
		e.ctRA.ClearInstancesBefore(minRecoveryID)
	}
}
