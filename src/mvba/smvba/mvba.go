package smvba

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sync"

	"github.com/vmihailenco/msgpack"
)

const (
	spbDomain   = "SMVBA-SPB"
	MaxViewNum  = 512
)

type ViewCert struct {
	IsYes bool
	View  int
	QC    *bls.QC
}

type SPBProof struct {
	Certs []ViewCert
}

type spbSlot struct {
	gotPB1          bool
	gotPB2          bool
	valHash         []byte
	value           []byte
	pb1Votes        map[int64][]byte
	pb2Votes        map[int64][]byte
	pb1QC           *bls.QC
	pb2QC           *bls.QC
	deliveredLockQC *bls.QC // Lock := (v_s, sigma_1) delivered at PB2 VAL receipt (Alg. 2 line 9)
}

func newSPBSlot() *spbSlot {
	return &spbSlot{
		pb1Votes: make(map[int64][]byte),
		pb2Votes: make(map[int64][]byte),
	}
}

type finishItem struct {
	value []byte
	hash  []byte
	qc2   *bls.QC
}

type viewState struct {
	spbs        map[int64]*spbSlot
	finishes    map[int64]*finishItem
	doneSent    bool
	doneSenders map[int64]struct{}
	coinShares  map[int64][]byte
	abandoned   bool
	leaderKnown bool
	leader      int

	preVoteSent bool
	voteSent    bool
	yFlag       bool
	nFlag       bool
	yesVal      []byte
	yesHash     []byte
	yesLockQC   *bls.QC
	pnShares    map[int64][]byte
	pnQC        *bls.QC

	yFinShares map[int64][]byte
	nFinShares map[int64][]byte
	votedSrc   map[int64]bool
	viewDone   bool

	pendingPB1   map[int64]message.SMVBAMessage
	pendingHalts []message.SMVBAMessage
	pendingVotes []message.SMVBAMessage
}

func newViewState() *viewState {
	return &viewState{
		spbs:        make(map[int64]*spbSlot),
		finishes:    make(map[int64]*finishItem),
		doneSenders: make(map[int64]struct{}),
		coinShares:  make(map[int64][]byte),
		leader:      -1,
		pnShares:    make(map[int64][]byte),
		yFinShares:  make(map[int64][]byte),
		nFinShares:  make(map[int64][]byte),
		votedSrc:    make(map[int64]bool),
		pendingPB1:  make(map[int64]message.SMVBAMessage),
	}
}

type PredicateFunc func(value []byte) bool

type smvbaInstance struct {
	mu                sync.Mutex
	initialized       bool
	predicate         PredicateFunc
	pendingBeforeInit []message.SMVBAMessage

	curView    int
	curValue   []byte
	curProof   SPBProof
	leaders    map[int]int
	views      map[int]*viewState
	haltSent      bool
	decided       bool
	decidedVal    []byte
	done          chan struct{}
	startMs       int64
	leaderKnownMs int64
	decidedMs     int64
}

func newSMVBAInstance() *smvbaInstance {
	return &smvbaInstance{
		leaders: make(map[int]int),
		views:   make(map[int]*viewState),
		done:    make(chan struct{}),
	}
}

func (inst *smvbaInstance) getViewLocked(v int) *viewState {
	vw, ok := inst.views[v]
	if !ok {
		vw = newViewState()
		inst.views[v] = vw
	}
	return vw
}

func (vw *viewState) getSPBLocked(sender int64) *spbSlot {
	sl, ok := vw.spbs[sender]
	if !ok {
		sl = newSPBSlot()
		vw.spbs[sender] = sl
	}
	return sl
}

type outboundMsg struct {
	unicast bool
	dest    int64
	msg     message.SMVBAMessage
}

// QCMode selects the signature scheme used for SPB / PreVote / Vote quorum certificates.
// Note: Common coin (Election) always uses Boldyreva's (n, 2f+1) threshold BLS signature.
type QCMode int

const (
	// QCModeKOSKBLS uses KOSK BLS12-381 multi-signatures with optimistic aggregation (JUMBO).
	QCModeKOSKBLS QCMode = iota
	// QCModeECDSA uses concatenated (2f+1) individual ECDSA signatures verified per share/QC (sDumbo & Dumbo-NG papers).
	QCModeECDSA
)

// Engine executes Speeding Dumbo sMVBA (NDSS '22 Algorithms 2-7) with O(n^2) message complexity,
// 1/2 static quality, 0-step shortcut Halt fast-path, and 2-step PreVote/Vote view-change fallback.
type Engine struct {
	ctx       context.Context
	nodeID    int64
	n         int
	q         quorum.Params
	qcMode    QCMode
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	mu                sync.RWMutex
	instances         map[int]*smvbaInstance
	minActiveInstance int
}

func NewEngine(
	ctx context.Context,
	nodeID int64,
	n int,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *Engine {
	return NewEngineWithMode(ctx, nodeID, n, QCModeKOSKBLS, crypto, transport, log)
}

func NewEngineWithMode(
	ctx context.Context,
	nodeID int64,
	n int,
	mode QCMode,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *Engine {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	return &Engine{
		ctx:       ctx,
		nodeID:    nodeID,
		n:         n,
		q:         quorum.NewParams(n),
		qcMode:    mode,
		crypto:    crypto,
		transport: transport,
		log:       log,
		instances: make(map[int]*smvbaInstance),
	}
}

func (e *Engine) hasVoteCrypto() bool {
	if e.crypto == nil {
		return false
	}
	if e.qcMode == QCModeECDSA {
		return e.crypto.ECDSA() != nil
	}
	return e.crypto.BLS() != nil
}

func (e *Engine) signVote(payload []byte) []byte {
	if e.crypto == nil {
		return nil
	}
	if e.qcMode == QCModeECDSA {
		ecdsaKS := e.crypto.ECDSA()
		if ecdsaKS == nil {
			return nil
		}
		return ecdsaKS.Sign(payload)
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return nil
	}
	return blsKS.Sign(payload)
}

func (e *Engine) verifyVoteShare(signerID int64, payload []byte, share []byte) bool {
	if e.crypto == nil || len(share) == 0 {
		return false
	}
	if e.qcMode == QCModeECDSA {
		ecdsaKS := e.crypto.ECDSA()
		return ecdsaKS != nil && ecdsaKS.Verify(signerID, payload, share)
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil || len(share) != bls.SigSize || blsKS.IsBlocked(signerID) {
		return false
	}
	if !blsKS.VerifyShare(signerID, payload, share) {
		blsKS.BlockSigner(signerID)
		return false
	}
	return true
}

func (e *Engine) combineQC(payload []byte, shares map[int64][]byte) (*bls.QC, []int64, bool) {
	if e.crypto == nil {
		return nil, nil, false
	}
	if e.qcMode == QCModeECDSA {
		ecdsaKS := e.crypto.ECDSA()
		if ecdsaKS == nil {
			return nil, nil, false
		}
		qc, ok := ecdsaKS.ConcatenateQC(e.n, e.q.QuorumSize(), shares)
		return qc, nil, ok
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return nil, nil, false
	}
	return blsKS.TryAggregateQC(payload, e.q.QuorumSize(), shares)
}

func (e *Engine) verifyQC(payload []byte, qc *bls.QC) bool {
	if e.crypto == nil || qc == nil {
		return false
	}
	if e.qcMode == QCModeECDSA {
		ecdsaKS := e.crypto.ECDSA()
		return ecdsaKS != nil && ecdsaKS.VerifyConcatenatedQC(e.n, payload, e.q.QuorumSize(), qc)
	}
	blsKS := e.crypto.BLS()
	return blsKS != nil && blsKS.VerifyQC(payload, e.q.QuorumSize(), qc)
}

func (e *Engine) getOrCreate(instanceID int) (*smvbaInstance, bool) {
	e.mu.RLock()
	if e.minActiveInstance > 0 && instanceID < e.minActiveInstance {
		e.mu.RUnlock()
		return nil, false
	}
	inst, ok := e.instances[instanceID]
	e.mu.RUnlock()
	if ok {
		return inst, true
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.minActiveInstance > 0 && instanceID < e.minActiveInstance {
		return nil, false
	}
	inst, ok = e.instances[instanceID]
	if !ok {
		inst = newSMVBAInstance()
		e.instances[instanceID] = inst
	}
	return inst, true
}

func (e *Engine) dispatch(out []outboundMsg) {
	for i := range out {
		raw, err := out[i].msg.Serialize()
		if err != nil {
			continue
		}
		if out[i].unicast {
			e.transport.SendTo(out[i].dest, message.MVBA, raw)
		} else {
			e.transport.Broadcast(message.MVBA, raw)
		}
	}
}

// ProposeAndWait activates sMVBA[instanceID] with external validity predicate and input proposal,
// blocking until sMVBA decides a common valid value or ctx is cancelled.
func (e *Engine) ProposeAndWait(
	ctx context.Context,
	instanceID int,
	proposal []byte,
	predicate PredicateFunc,
) ([]byte, error) {
	if len(proposal) == 0 {
		return nil, fmt.Errorf("empty sMVBA proposal")
	}
	if predicate != nil && !predicate(proposal) {
		return nil, fmt.Errorf("local sMVBA proposal failed external predicate for instance %d", instanceID)
	}
	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return nil, fmt.Errorf("stale sMVBA instance %d", instanceID)
	}

	valCopy := make([]byte, len(proposal))
	copy(valCopy, proposal)

	var early []message.SMVBAMessage
	var out []outboundMsg

	inst.mu.Lock()
	if !inst.initialized {
		inst.initialized = true
		inst.startMs = utils.MakeTimestamp()
		inst.predicate = predicate
		inst.curView = 1
		inst.curValue = valCopy
		inst.curProof = SPBProof{}
		early = inst.pendingBeforeInit
		inst.pendingBeforeInit = nil
		if !inst.decided {
			out = append(out, e.enterViewLocked(instanceID, inst, 1)...)
		}
	}
	done := inst.done
	inst.mu.Unlock()

	e.dispatch(out)
	for _, m := range early {
		e.processMessage(instanceID, inst, m)
	}

	select {
	case <-done:
		inst.mu.Lock()
		res := make([]byte, len(inst.decidedVal))
		copy(res, inst.decidedVal)
		inst.mu.Unlock()
		return res, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-e.ctx.Done():
		return nil, e.ctx.Err()
	}
}

func (e *Engine) enterViewLocked(instanceID int, inst *smvbaInstance, view int) []outboundMsg {
	if inst.decided || view >= MaxViewNum {
		return nil
	}
	vw := inst.getViewLocked(view)
	var out []outboundMsg

	if !vw.abandoned {
		rawProof, err := msgpack.Marshal(inst.curProof)
		if err == nil {
			valCopy := make([]byte, len(inst.curValue))
			copy(valCopy, inst.curValue)
			valHash := cryptolib.GenHash(valCopy)
			out = append(out, outboundMsg{
				msg: message.SMVBAMessage{
					Mtype:    message.SMVBA_SPB_VAL,
					Instance: instanceID,
					View:     view,
					Step:     1,
					Source:   e.nodeID,
					Sender:   e.nodeID,
					Hash:     valHash,
					Value:    valCopy,
					Proof:    rawProof,
				},
			})
		}
	}

	// If peer messages already resolved leader election for this view, run post-election step immediately.
	if vw.leaderKnown {
		out = append(out, e.afterLeaderKnownLocked(instanceID, inst, view, vw)...)
	}
	return out
}

func (e *Engine) makeDoneMsgLocked(instanceID int, view int, vw *viewState) []outboundMsg {
	if vw.doneSent {
		return nil
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return nil
	}
	coinShare := blsKS.CoinSignShare(bls.FormatSMVBACoinMsg(instanceID, view))
	if len(coinShare) == 0 {
		return nil
	}
	vw.doneSent = true
	return []outboundMsg{{
		msg: message.SMVBAMessage{
			Mtype:     message.SMVBA_DONE,
			Instance:  instanceID,
			View:      view,
			Source:    e.nodeID,
			CoinShare: coinShare,
		},
	}}
}

func (e *Engine) decideAndHaltLocked(
	instanceID int,
	inst *smvbaInstance,
	view int,
	vw *viewState,
	leader int64,
	val []byte,
	valHash []byte,
	qc2 *bls.QC,
) []outboundMsg {
	var out []outboundMsg
	// Always ensure our Done+CoinShare was sent for `view` so slower honest peers can reconstruct Election[<id, view>].
	out = append(out, e.makeDoneMsgLocked(instanceID, view, vw)...)
	if !inst.haltSent {
		inst.haltSent = true
		vCopy := make([]byte, len(val))
		copy(vCopy, val)
		hCopy := make([]byte, len(valHash))
		copy(hCopy, valHash)
		out = append(out, outboundMsg{
			msg: message.SMVBAMessage{
				Mtype:    message.SMVBA_HALT,
				Instance: instanceID,
				View:     view,
				Source:   e.nodeID,
				Sender:   leader,
				Hash:     hCopy,
				Value:    vCopy,
				QC2:      qc2.Clone(),
			},
		})
	}
	if !inst.decided {
		now := utils.MakeTimestamp()
		if inst.leaderKnownMs == 0 {
			inst.leaderKnownMs = now
		}
		inst.decidedMs = now
		inst.decided = true
		inst.decidedVal = make([]byte, len(val))
		copy(inst.decidedVal, val)
		close(inst.done)
	}
	return out
}

func (e *Engine) afterLeaderKnownLocked(
	instanceID int,
	inst *smvbaInstance,
	view int,
	vw *viewState,
) []outboundMsg {
	if inst.decided || !vw.leaderKnown {
		return nil
	}
	leader := int64(vw.leader)

	// Alg. 5 lines 12-16: Short-cut output if Finish_leader is already in F_R.
	if fin, ok := vw.finishes[leader]; ok {
		return e.decideAndHaltLocked(instanceID, inst, view, vw, leader, fin.value, fin.hash, fin.qc2)
	}

	if inst.curView != view || vw.preVoteSent {
		return nil
	}

	if !e.hasVoteCrypto() {
		return nil
	}

	vw.preVoteSent = true
	sl := vw.getSPBLocked(leader)
	if sl.deliveredLockQC != nil && len(sl.value) > 0 {
		// Alg. 3 lines 11-13: multicast (PreVote, id, R, l, Yes, v_l, sigma_1).
		vCopy := make([]byte, len(sl.value))
		copy(vCopy, sl.value)
		hCopy := make([]byte, len(sl.valHash))
		copy(hCopy, sl.valHash)
		return []outboundMsg{{
			msg: message.SMVBAMessage{
				Mtype:    message.SMVBA_PREVOTE,
				Instance: instanceID,
				View:     view,
				Source:   e.nodeID,
				Sender:   leader,
				VoteYes:  true,
				Hash:     hCopy,
				Value:    vCopy,
				QC1:      sl.deliveredLockQC.Clone(),
			},
		}}
	}

	// Alg. 3 lines 14-16: multicast (PreVote, id, R, l, No, null, rho_{pn,i}).
	rhoPN := e.signVote(bls.FormatSMVBAPreVoteNoMsg(instanceID, view, leader))
	if len(rhoPN) == 0 {
		return nil
	}
	return []outboundMsg{{
		msg: message.SMVBAMessage{
			Mtype:    message.SMVBA_PREVOTE,
			Instance: instanceID,
			View:     view,
			Source:   e.nodeID,
			Sender:   leader,
			VoteYes:  false,
			SigShare: rhoPN,
		},
	}}
}

// checkValue implements Algorithm 4 of Speeding Dumbo (sMVBA SPB external predicate).
func (e *Engine) checkValue(
	instanceID int,
	view int,
	value []byte,
	rawProof []byte,
	leaders map[int]int,
	pred PredicateFunc,
) bool {
	if len(value) == 0 {
		return false
	}
	if pred != nil && !pred(value) {
		return false
	}
	var proof SPBProof
	if len(rawProof) > 0 {
		if err := msgpack.Unmarshal(rawProof, &proof); err != nil {
			return false
		}
	}
	if view == 1 {
		return len(proof.Certs) == 0
	}
	if len(proof.Certs) == 0 || !e.hasVoteCrypto() {
		return false
	}

	first := proof.Certs[0]
	if !first.IsYes {
		// Subcase A: Pure UnLocked (No) certificates for views 1 .. view-1.
		if len(proof.Certs) != view-1 {
			return false
		}
		for k := 1; k <= view-1; k++ {
			c := proof.Certs[k-1]
			if c.IsYes || c.View != k || c.QC == nil {
				return false
			}
			lk, ok := leaders[k]
			if !ok {
				return false
			}
			if !e.verifyQC(bls.FormatSMVBAVoteNoMsg(instanceID, k, int64(lk)), c.QC) {
				return false
			}
		}
		return true
	}

	// Subcase B: PB1 Lock (Yes) at some view r in [1 .. view-1], followed by UnLocked (No) for k in [r+1 .. view-1].
	r := first.View
	if r < 1 || r > view-1 || first.QC == nil {
		return false
	}
	if len(proof.Certs) != view-r {
		return false
	}
	lr, ok := leaders[r]
	if !ok {
		return false
	}
	valHash := cryptolib.GenHash(value)
	if !e.verifyQC(bls.FormatPBMsg(spbDomain, instanceID, r, int64(lr), 1, valHash), first.QC) {
		return false
	}
	for k := r + 1; k <= view-1; k++ {
		c := proof.Certs[k-r]
		if c.IsYes || c.View != k || c.QC == nil {
			return false
		}
		lk, ok := leaders[k]
		if !ok {
			return false
		}
		if !e.verifyQC(bls.FormatSMVBAVoteNoMsg(instanceID, k, int64(lk)), c.QC) {
			return false
		}
	}
	return true
}

func (e *Engine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeSMVBAMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Instance <= 0 || msg.View < 1 || msg.View >= MaxViewNum {
		return
	}
	if msg.Source < 0 || int(msg.Source) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid sMVBA MAC from node %d", msg.Source))
		return
	}

	inst, ok := e.getOrCreate(msg.Instance)
	if !ok {
		return
	}

	inst.mu.Lock()
	if !inst.initialized {
		// Buffer early messages until ProposeAndWait registers the instance's external predicate.
		if len(inst.pendingBeforeInit) < e.n*32 {
			inst.pendingBeforeInit = append(inst.pendingBeforeInit, msg)
		}
		inst.mu.Unlock()
		return
	}
	if inst.decided && msg.Mtype != message.SMVBA_DONE {
		inst.mu.Unlock()
		return
	}
	inst.mu.Unlock()

	e.processMessage(msg.Instance, inst, msg)
}

func (e *Engine) processMessage(instanceID int, inst *smvbaInstance, msg message.SMVBAMessage) {
	switch msg.Mtype {
	case message.SMVBA_SPB_VAL:
		e.handleSPBVal(instanceID, inst, msg)
	case message.SMVBA_SPB_VOTE:
		e.handleSPBVote(instanceID, inst, msg)
	case message.SMVBA_FIN:
		e.handleFIN(instanceID, inst, msg)
	case message.SMVBA_DONE:
		e.handleDone(instanceID, inst, msg)
	case message.SMVBA_HALT:
		e.handleHalt(instanceID, inst, msg)
	case message.SMVBA_PREVOTE:
		e.handlePreVote(instanceID, inst, msg)
	case message.SMVBA_VOTE:
		e.handleVote(instanceID, inst, msg)
	}
}

func (e *Engine) handleSPBVal(instanceID int, inst *smvbaInstance, msg message.SMVBAMessage) {
	if msg.Source != msg.Sender || msg.Sender < 0 || int(msg.Sender) >= e.n || len(msg.Value) == 0 {
		return
	}
	if msg.Step != 1 && msg.Step != 2 {
		return
	}
	computedHash := cryptolib.GenHash(msg.Value)
	if len(msg.Hash) > 0 && !bytes.Equal(computedHash, msg.Hash) {
		return
	}
	if !e.hasVoteCrypto() {
		return
	}

	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw := inst.getViewLocked(msg.View)
	if vw.abandoned {
		inst.mu.Unlock()
		return
	}
	sl := vw.getSPBLocked(msg.Sender)
	if (msg.Step == 1 && sl.gotPB1) || (msg.Step == 2 && sl.gotPB2) {
		inst.mu.Unlock()
		return
	}

	var leadersSnap map[int]int
	if msg.Step == 1 && msg.View > 1 {
		for k := 1; k < msg.View; k++ {
			if _, ok := inst.leaders[k]; !ok {
				// Cache PB1 until earlier views' leaders are locally known.
				if _, exists := vw.pendingPB1[msg.Sender]; !exists {
					vw.pendingPB1[msg.Sender] = msg
				}
				inst.mu.Unlock()
				return
			}
		}
		leadersSnap = make(map[int]int, msg.View-1)
		for k := 1; k < msg.View; k++ {
			leadersSnap[k] = inst.leaders[k]
		}
	}
	pred := inst.predicate
	inst.mu.Unlock()

	if msg.Step == 1 {
		// Alg. 2 line 10: external CheckValue predicate runs strictly in PB1.
		if !e.checkValue(instanceID, msg.View, msg.Value, msg.Proof, leadersSnap, pred) {
			return
		}
	} else {
		// Alg. 2 line 11: PB2 verifies sigma_1 from PB1 (no external predicate re-run).
		if msg.QC1 == nil {
			return
		}
		if !e.verifyQC(bls.FormatPBMsg(spbDomain, instanceID, msg.View, msg.Sender, 1, computedHash), msg.QC1) {
			return
		}
	}

	share := e.signVote(bls.FormatPBMsg(spbDomain, instanceID, msg.View, msg.Sender, msg.Step, computedHash))
	if len(share) == 0 {
		return
	}

	var out []outboundMsg
	inst.mu.Lock()
	if !inst.decided {
		vw = inst.getViewLocked(msg.View)
		if !vw.abandoned {
			sl = vw.getSPBLocked(msg.Sender)
			if msg.Step == 1 && !sl.gotPB1 {
				sl.gotPB1 = true
				sl.valHash = computedHash
				sl.value = make([]byte, len(msg.Value))
				copy(sl.value, msg.Value)
				out = append(out, outboundMsg{
					unicast: true,
					dest:    msg.Sender,
					msg: message.SMVBAMessage{
						Mtype:    message.SMVBA_SPB_VOTE,
						Instance: instanceID,
						View:     msg.View,
						Step:     1,
						Source:   e.nodeID,
						Sender:   msg.Sender,
						Hash:     computedHash,
						SigShare: share,
					},
				})
			} else if msg.Step == 2 && !sl.gotPB2 {
				if len(sl.valHash) == 0 || bytes.Equal(sl.valHash, computedHash) {
					sl.gotPB2 = true
					sl.valHash = computedHash
					if len(sl.value) == 0 {
						sl.value = make([]byte, len(msg.Value))
						copy(sl.value, msg.Value)
					}
					sl.deliveredLockQC = msg.QC1.Clone()
					out = append(out, outboundMsg{
						unicast: true,
						dest:    msg.Sender,
						msg: message.SMVBAMessage{
							Mtype:    message.SMVBA_SPB_VOTE,
							Instance: instanceID,
							View:     msg.View,
							Step:     2,
							Source:   e.nodeID,
							Sender:   msg.Sender,
							Hash:     computedHash,
							SigShare: share,
						},
					})
				}
			}
		}
	}
	inst.mu.Unlock()

	e.dispatch(out)
}

func (e *Engine) handleSPBVote(instanceID int, inst *smvbaInstance, msg message.SMVBAMessage) {
	if msg.Sender != e.nodeID || (msg.Step != 1 && msg.Step != 2) || len(msg.Hash) == 0 || len(msg.SigShare) == 0 || !e.hasVoteCrypto() {
		return
	}
	if e.qcMode == QCModeKOSKBLS {
		blsKS := e.crypto.BLS()
		if len(msg.SigShare) != bls.SigSize || blsKS == nil || blsKS.IsBlocked(msg.Source) {
			return
		}
	}

	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw := inst.getViewLocked(msg.View)
	sl := vw.getSPBLocked(e.nodeID)
	if (msg.Step == 1 && sl.pb1QC != nil) || (msg.Step == 2 && sl.pb2QC != nil) {
		inst.mu.Unlock()
		return
	}
	if len(sl.valHash) > 0 && !bytes.Equal(sl.valHash, msg.Hash) {
		inst.mu.Unlock()
		return
	}
	var preVotesMap map[int64][]byte
	if msg.Step == 1 {
		preVotesMap = sl.pb1Votes
	} else {
		preVotesMap = sl.pb2Votes
	}
	if _, dup := preVotesMap[msg.Source]; dup {
		inst.mu.Unlock()
		return
	}
	inst.mu.Unlock()

	if e.qcMode == QCModeECDSA {
		// sDumbo Alg. 6 line 7: verify each incoming ECDSA vote share individually upon receipt.
		if !e.verifyVoteShare(msg.Source, bls.FormatPBMsg(spbDomain, instanceID, msg.View, e.nodeID, msg.Step, msg.Hash), msg.SigShare) {
			return
		}
	}

	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw = inst.getViewLocked(msg.View)
	sl = vw.getSPBLocked(e.nodeID)
	if (msg.Step == 1 && sl.pb1QC != nil) || (msg.Step == 2 && sl.pb2QC != nil) {
		inst.mu.Unlock()
		return
	}
	if len(sl.valHash) > 0 && !bytes.Equal(sl.valHash, msg.Hash) {
		inst.mu.Unlock()
		return
	}

	var votesMap map[int64][]byte
	if msg.Step == 1 {
		votesMap = sl.pb1Votes
	} else {
		votesMap = sl.pb2Votes
	}
	if _, dup := votesMap[msg.Source]; dup {
		inst.mu.Unlock()
		return
	}
	shCopy := make([]byte, len(msg.SigShare))
	copy(shCopy, msg.SigShare)
	votesMap[msg.Source] = shCopy

	readyToAgg := len(sl.value) > 0 && len(votesMap) >= e.q.QuorumSize()
	if !readyToAgg {
		inst.mu.Unlock()
		return
	}
	sharesSnap := make(map[int64][]byte, len(votesMap))
	for id, s := range votesMap {
		sharesSnap[id] = s
	}
	valHash := make([]byte, len(sl.valHash))
	copy(valHash, sl.valHash)
	valCopy := make([]byte, len(sl.value))
	copy(valCopy, sl.value)
	inst.mu.Unlock()

	qc, evicted, ok := e.combineQC(
		bls.FormatPBMsg(spbDomain, instanceID, msg.View, e.nodeID, msg.Step, valHash),
		sharesSnap,
	)

	var out []outboundMsg
	inst.mu.Lock()
	if !inst.decided {
		vw = inst.getViewLocked(msg.View)
		sl = vw.getSPBLocked(e.nodeID)
		targetMap := sl.pb1Votes
		if msg.Step == 2 {
			targetMap = sl.pb2Votes
		}
		for _, bad := range evicted {
			delete(targetMap, bad)
		}
		if ok {
			if msg.Step == 1 && sl.pb1QC == nil {
				sl.pb1QC = qc
				sl.pb1Votes = nil
				if !vw.abandoned {
					out = append(out, outboundMsg{
						msg: message.SMVBAMessage{
							Mtype:    message.SMVBA_SPB_VAL,
							Instance: instanceID,
							View:     msg.View,
							Step:     2,
							Source:   e.nodeID,
							Sender:   e.nodeID,
							Hash:     valHash,
							Value:    valCopy,
							QC1:      qc.Clone(),
						},
					})
				}
			} else if msg.Step == 2 && sl.pb2QC == nil {
				sl.pb2QC = qc
				sl.pb2Votes = nil
				// Alg. 5 lines 1-2: upon SPB delivers Finish, multicast (FIN, id, R, Finish).
				out = append(out, outboundMsg{
					msg: message.SMVBAMessage{
						Mtype:    message.SMVBA_FIN,
						Instance: instanceID,
						View:     msg.View,
						Source:   e.nodeID,
						Sender:   e.nodeID,
						Hash:     valHash,
						Value:    valCopy,
						QC2:      qc.Clone(),
					},
				})
			}
		}
	}
	inst.mu.Unlock()

	e.dispatch(out)
}

func (e *Engine) handleFIN(instanceID int, inst *smvbaInstance, msg message.SMVBAMessage) {
	if msg.Sender < 0 || int(msg.Sender) >= e.n || len(msg.Value) == 0 || msg.QC2 == nil {
		return
	}
	computedHash := cryptolib.GenHash(msg.Value)
	if len(msg.Hash) > 0 && !bytes.Equal(computedHash, msg.Hash) {
		return
	}
	if !e.hasVoteCrypto() {
		return
	}

	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw := inst.getViewLocked(msg.View)
	if _, exists := vw.finishes[msg.Sender]; exists {
		inst.mu.Unlock()
		return
	}
	inst.mu.Unlock()

	// Alg. 5 lines 4-6: verify sigma_2 in FIN.
	if !e.verifyQC(bls.FormatPBMsg(spbDomain, instanceID, msg.View, msg.Sender, 2, computedHash), msg.QC2) {
		return
	}

	var out []outboundMsg
	inst.mu.Lock()
	if !inst.decided {
		vw = inst.getViewLocked(msg.View)
		if _, exists := vw.finishes[msg.Sender]; !exists {
			vCopy := make([]byte, len(msg.Value))
			copy(vCopy, msg.Value)
			vw.finishes[msg.Sender] = &finishItem{
				value: vCopy,
				hash:  computedHash,
				qc2:   msg.QC2.Clone(),
			}
			if vw.leaderKnown && int64(vw.leader) == msg.Sender {
				out = append(out, e.decideAndHaltLocked(instanceID, inst, msg.View, vw, msg.Sender, vCopy, computedHash, msg.QC2)...)
			} else if len(vw.finishes) >= e.q.QuorumSize() && !vw.doneSent {
				// Alg. 5 lines 7-8: wait for n - f FIN -> start Election phase (multicast Done + CoinShare).
				out = append(out, e.makeDoneMsgLocked(instanceID, msg.View, vw)...)
			}
		}
	}
	inst.mu.Unlock()

	e.dispatch(out)
}

func (e *Engine) handleDone(instanceID int, inst *smvbaInstance, msg message.SMVBAMessage) {
	if len(msg.CoinShare) != bls.SigSize {
		return
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return
	}

	inst.mu.Lock()
	vw := inst.getViewLocked(msg.View)
	if _, dup := vw.doneSenders[msg.Source]; dup {
		inst.mu.Unlock()
		return
	}
	inst.mu.Unlock()

	// Alg. 7 line 8: verify each incoming threshold coin share upon receipt.
	coinInput := bls.FormatSMVBACoinMsg(instanceID, msg.View)
	if !blsKS.CoinVerifyShare(msg.Source, coinInput, msg.CoinShare) {
		return
	}

	var out []outboundMsg
	var tryCoin bool
	var coinSnap map[int64][]byte

	inst.mu.Lock()
	vw = inst.getViewLocked(msg.View)
	if _, dup := vw.doneSenders[msg.Source]; dup {
		inst.mu.Unlock()
		return
	}
	vw.doneSenders[msg.Source] = struct{}{}
	if !vw.leaderKnown && vw.coinShares != nil {
		shCopy := make([]byte, len(msg.CoinShare))
		copy(shCopy, msg.CoinShare)
		vw.coinShares[msg.Source] = shCopy
	}

	// Alg. 5 lines 9-11: amplify Done + CoinShare at f + 1 Done messages (even if already decided so peers can verify Halt!).
	if len(vw.doneSenders) >= e.q.SQuorumSize() && !vw.doneSent {
		out = append(out, e.makeDoneMsgLocked(instanceID, msg.View, vw)...)
	}
	if !inst.decided && !vw.leaderKnown && len(vw.doneSenders) >= e.q.QuorumSize() && len(vw.coinShares) >= e.q.QuorumSize() {
		tryCoin = true
		coinSnap = make(map[int64][]byte, len(vw.coinShares))
		for id, s := range vw.coinShares {
			coinSnap[id] = s
		}
	}
	inst.mu.Unlock()

	e.dispatch(out)
	if !tryCoin {
		return
	}

	_, leader, ok := blsKS.CombineVerifiedCoin(coinInput, coinSnap)

	var postOut []outboundMsg
	var replayHalts []message.SMVBAMessage
	var replayVotes []message.SMVBAMessage
	var replayPB1s []message.SMVBAMessage

	inst.mu.Lock()
	vw = inst.getViewLocked(msg.View)
	if ok && !vw.leaderKnown {
		// Alg. 3 lines 7-9: abandon all SPBs in view R and reveal leader l.
		vw.abandoned = true
		vw.leaderKnown = true
		vw.leader = leader
		vw.coinShares = nil
		inst.leaders[msg.View] = leader
		if !inst.decided {
			inst.leaderKnownMs = utils.MakeTimestamp()
		}

		replayHalts = vw.pendingHalts
		vw.pendingHalts = nil
		replayVotes = vw.pendingVotes
		vw.pendingVotes = nil

		for vNum, higherVW := range inst.views {
			if vNum > msg.View && len(higherVW.pendingPB1) > 0 {
				for _, pm := range higherVW.pendingPB1 {
					replayPB1s = append(replayPB1s, pm)
				}
				higherVW.pendingPB1 = make(map[int64]message.SMVBAMessage)
			}
		}

		if !inst.decided {
			postOut = append(postOut, e.afterLeaderKnownLocked(instanceID, inst, msg.View, vw)...)
		}
	}
	inst.mu.Unlock()

	e.dispatch(postOut)
	for _, hm := range replayHalts {
		e.handleHalt(instanceID, inst, hm)
	}
	for _, vm := range replayVotes {
		e.processMessage(instanceID, inst, vm)
	}
	for _, pm := range replayPB1s {
		e.handleSPBVal(instanceID, inst, pm)
	}
}

func (e *Engine) handleHalt(instanceID int, inst *smvbaInstance, msg message.SMVBAMessage) {
	if msg.Sender < 0 || int(msg.Sender) >= e.n || len(msg.Value) == 0 || msg.QC2 == nil {
		return
	}
	computedHash := cryptolib.GenHash(msg.Value)
	if len(msg.Hash) > 0 && !bytes.Equal(computedHash, msg.Hash) {
		return
	}
	if !e.hasVoteCrypto() {
		return
	}

	var preOut []outboundMsg
	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw := inst.getViewLocked(msg.View)
	if !vw.leaderKnown {
		// Cache Halt until local Election[<id, msg.View>] resolves, and contribute our Done+CoinShare so the coin resolves!
		if len(vw.pendingHalts) < e.n*2 {
			vw.pendingHalts = append(vw.pendingHalts, msg)
		}
		preOut = append(preOut, e.makeDoneMsgLocked(instanceID, msg.View, vw)...)
		inst.mu.Unlock()
		e.dispatch(preOut)
		return
	}
	if int64(vw.leader) != msg.Sender {
		inst.mu.Unlock()
		return
	}
	inst.mu.Unlock()

	// Alg. 5 lines 19-22: verify sigma_2 on leader's value.
	if !e.verifyQC(bls.FormatPBMsg(spbDomain, instanceID, msg.View, msg.Sender, 2, computedHash), msg.QC2) {
		return
	}

	var out []outboundMsg
	inst.mu.Lock()
	if !inst.decided {
		vw = inst.getViewLocked(msg.View)
		if vw.leaderKnown && int64(vw.leader) == msg.Sender {
			out = append(out, e.decideAndHaltLocked(instanceID, inst, msg.View, vw, msg.Sender, msg.Value, computedHash, msg.QC2)...)
		}
	}
	inst.mu.Unlock()

	e.dispatch(out)
}

func (e *Engine) handlePreVote(instanceID int, inst *smvbaInstance, msg message.SMVBAMessage) {
	if !e.hasVoteCrypto() {
		return
	}

	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw := inst.getViewLocked(msg.View)
	if !vw.leaderKnown {
		if len(vw.pendingVotes) < e.n*4 {
			vw.pendingVotes = append(vw.pendingVotes, msg)
		}
		inst.mu.Unlock()
		return
	}
	if int64(vw.leader) != msg.Sender || vw.voteSent {
		inst.mu.Unlock()
		return
	}
	leader := int64(vw.leader)
	inst.mu.Unlock()

	if msg.VoteYes {
		// Alg. 5 lines 23-26: upon (PreVote, id, R, l, Yes, v_l, sigma_1).
		if len(msg.Value) == 0 || msg.QC1 == nil {
			return
		}
		computedHash := cryptolib.GenHash(msg.Value)
		if len(msg.Hash) > 0 && !bytes.Equal(computedHash, msg.Hash) {
			return
		}
		if !e.verifyQC(bls.FormatPBMsg(spbDomain, instanceID, msg.View, leader, 1, computedHash), msg.QC1) {
			return
		}
		rho2 := e.signVote(bls.FormatPBMsg(spbDomain, instanceID, msg.View, leader, 2, computedHash))
		if len(rho2) == 0 {
			return
		}

		var out []outboundMsg
		inst.mu.Lock()
		if !inst.decided {
			vw = inst.getViewLocked(msg.View)
			if !vw.voteSent && !vw.nFlag {
				vw.yFlag = true
				vw.yesVal = make([]byte, len(msg.Value))
				copy(vw.yesVal, msg.Value)
				vw.yesHash = computedHash
				vw.yesLockQC = msg.QC1.Clone()
				if inst.curView == msg.View {
					vw.voteSent = true
					out = append(out, outboundMsg{
						msg: message.SMVBAMessage{
							Mtype:    message.SMVBA_VOTE,
							Instance: instanceID,
							View:     msg.View,
							Source:   e.nodeID,
							Sender:   leader,
							VoteYes:  true,
							Hash:     computedHash,
							Value:    vw.yesVal,
							QC1:      msg.QC1.Clone(),
							SigShare: rho2,
						},
					})
				}
			}
		}
		inst.mu.Unlock()
		e.dispatch(out)
		return
	}

	// Alg. 5 lines 27-33: upon (PreVote, id, R, l, No, null, rho_{pn,j}).
	if len(msg.SigShare) == 0 {
		return
	}
	if e.qcMode == QCModeKOSKBLS {
		blsKS := e.crypto.BLS()
		if len(msg.SigShare) != bls.SigSize || blsKS == nil || blsKS.IsBlocked(msg.Source) {
			return
		}
	}

	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw = inst.getViewLocked(msg.View)
	if vw.voteSent || vw.yFlag || vw.nFlag {
		inst.mu.Unlock()
		return
	}
	if _, dup := vw.pnShares[msg.Source]; dup {
		inst.mu.Unlock()
		return
	}
	inst.mu.Unlock()

	pnPayload := bls.FormatSMVBAPreVoteNoMsg(instanceID, msg.View, leader)
	if e.qcMode == QCModeECDSA {
		if !e.verifyVoteShare(msg.Source, pnPayload, msg.SigShare) {
			return
		}
	}

	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw = inst.getViewLocked(msg.View)
	if vw.voteSent || vw.yFlag || vw.nFlag {
		inst.mu.Unlock()
		return
	}
	if _, dup := vw.pnShares[msg.Source]; dup {
		inst.mu.Unlock()
		return
	}
	shCopy := make([]byte, len(msg.SigShare))
	copy(shCopy, msg.SigShare)
	vw.pnShares[msg.Source] = shCopy
	if len(vw.pnShares) < e.q.QuorumSize() {
		inst.mu.Unlock()
		return
	}
	pnSnap := make(map[int64][]byte, len(vw.pnShares))
	for id, s := range vw.pnShares {
		pnSnap[id] = s
	}
	inst.mu.Unlock()

	qcPN, evicted, ok := e.combineQC(pnPayload, pnSnap)

	var out []outboundMsg
	inst.mu.Lock()
	if !inst.decided {
		vw = inst.getViewLocked(msg.View)
		for _, bad := range evicted {
			delete(vw.pnShares, bad)
		}
		if ok && !vw.voteSent && !vw.yFlag && !vw.nFlag {
			rhoVN := e.signVote(bls.FormatSMVBAVoteNoMsg(instanceID, msg.View, leader))
			if len(rhoVN) > 0 {
				vw.nFlag = true
				vw.pnQC = qcPN
				vw.pnShares = nil
				if inst.curView == msg.View {
					vw.voteSent = true
					out = append(out, outboundMsg{
						msg: message.SMVBAMessage{
							Mtype:    message.SMVBA_VOTE,
							Instance: instanceID,
							View:     msg.View,
							Source:   e.nodeID,
							Sender:   leader,
							VoteYes:  false,
							QC1:      qcPN.Clone(),
							SigShare: rhoVN,
						},
					})
				}
			}
		}
	}
	inst.mu.Unlock()
	e.dispatch(out)
}

func (e *Engine) handleVote(instanceID int, inst *smvbaInstance, msg message.SMVBAMessage) {
	if len(msg.SigShare) == 0 || msg.QC1 == nil || !e.hasVoteCrypto() {
		return
	}
	if e.qcMode == QCModeKOSKBLS {
		blsKS := e.crypto.BLS()
		if len(msg.SigShare) != bls.SigSize || blsKS == nil || blsKS.IsBlocked(msg.Source) {
			return
		}
	}

	inst.mu.Lock()
	if inst.decided {
		inst.mu.Unlock()
		return
	}
	vw := inst.getViewLocked(msg.View)
	if !vw.leaderKnown {
		if len(vw.pendingVotes) < e.n*4 {
			vw.pendingVotes = append(vw.pendingVotes, msg)
		}
		inst.mu.Unlock()
		return
	}
	if int64(vw.leader) != msg.Sender || vw.viewDone || vw.votedSrc[msg.Source] {
		inst.mu.Unlock()
		return
	}
	leader := int64(vw.leader)
	inst.mu.Unlock()

	var computedHash []byte
	if msg.VoteYes {
		// Alg. 5 lines 34-37: verify sigma_1 and rho_{2,j}.
		if len(msg.Value) == 0 {
			return
		}
		computedHash = cryptolib.GenHash(msg.Value)
		if len(msg.Hash) > 0 && !bytes.Equal(computedHash, msg.Hash) {
			return
		}
		if !e.verifyQC(bls.FormatPBMsg(spbDomain, instanceID, msg.View, leader, 1, computedHash), msg.QC1) {
			return
		}
		if !e.verifyVoteShare(msg.Source, bls.FormatPBMsg(spbDomain, instanceID, msg.View, leader, 2, computedHash), msg.SigShare) {
			return
		}
	} else {
		// Alg. 5 lines 38-41: verify sigma_PN and rho_{vn,j}.
		if !e.verifyQC(bls.FormatSMVBAPreVoteNoMsg(instanceID, msg.View, leader), msg.QC1) {
			return
		}
		if !e.verifyVoteShare(msg.Source, bls.FormatSMVBAVoteNoMsg(instanceID, msg.View, leader), msg.SigShare) {
			return
		}
	}

	var out []outboundMsg
	inst.mu.Lock()
	if !inst.decided {
		vw = inst.getViewLocked(msg.View)
		if !vw.viewDone && !vw.votedSrc[msg.Source] {
			vw.votedSrc[msg.Source] = true
			shCopy := make([]byte, len(msg.SigShare))
			copy(shCopy, msg.SigShare)
			if msg.VoteYes {
				vw.yFinShares[msg.Source] = shCopy
				if len(vw.yesVal) == 0 {
					vw.yesVal = make([]byte, len(msg.Value))
					copy(vw.yesVal, msg.Value)
					vw.yesHash = computedHash
					vw.yesLockQC = msg.QC1.Clone()
				}
			} else {
				vw.nFinShares[msg.Source] = shCopy
			}

			totalVotes := len(vw.yFinShares) + len(vw.nFinShares)
			if inst.curView == msg.View && totalVotes >= e.q.QuorumSize() {
				vw.viewDone = true
				if len(vw.yFinShares) >= e.q.QuorumSize() {
					// Alg. 3 lines 23-26: all 2f+1 Votes are YES -> combine sigma_2, multicast Halt, output v_l.
					qc2, _, ok := e.combineQC(
						bls.FormatPBMsg(spbDomain, instanceID, msg.View, leader, 2, vw.yesHash),
						vw.yFinShares,
					)
					if ok {
						out = append(out, e.decideAndHaltLocked(instanceID, inst, msg.View, vw, leader, vw.yesVal, vw.yesHash, qc2)...)
					}
				} else if len(vw.nFinShares) >= e.q.QuorumSize() {
					// Alg. 3 lines 28-31: all 2f+1 Votes are NO -> combine sigma_VN, union into pi, advance to R+1.
					qcVN, _, ok := e.combineQC(
						bls.FormatSMVBAVoteNoMsg(instanceID, msg.View, leader),
						vw.nFinShares,
					)
					if ok {
						inst.curProof.Certs = append(inst.curProof.Certs, ViewCert{
							IsYes: false,
							View:  msg.View,
							QC:    qcVN,
						})
						inst.curView = msg.View + 1
						out = append(out, e.enterViewLocked(instanceID, inst, inst.curView)...)
					}
				} else {
					// Alg. 3 lines 32-34: mixed YES and NO -> reset pi = {(Yes, R, sigma_1)}, v_i = v_l, advance to R+1.
					inst.curProof = SPBProof{
						Certs: []ViewCert{{
							IsYes: true,
							View:  msg.View,
							QC:    vw.yesLockQC.Clone(),
						}},
					}
					inst.curValue = make([]byte, len(vw.yesVal))
					copy(inst.curValue, vw.yesVal)
					inst.curView = msg.View + 1
					out = append(out, e.enterViewLocked(instanceID, inst, inst.curView)...)
				}
			}
		}
	}
	inst.mu.Unlock()
	e.dispatch(out)
}

// GetInstanceTimings returns (spbElectionMs, voteOrHaltMs, ok) for sDumbo and Dumbo-NG BreakdownLog calculation.
func (e *Engine) GetInstanceTimings(instanceID int) (int64, int64, bool) {
	e.mu.RLock()
	inst, ok := e.instances[instanceID]
	e.mu.RUnlock()
	if !ok {
		return 0, 0, false
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if inst.startMs == 0 || inst.decidedMs == 0 {
		return 0, 0, false
	}
	lk := inst.leaderKnownMs
	if lk < inst.startMs {
		lk = inst.startMs
	}
	if lk > inst.decidedMs {
		lk = inst.decidedMs
	}
	return lk - inst.startMs, inst.decidedMs - lk, true
}

func (e *Engine) ClearInstancesBefore(minInstanceID int) {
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
