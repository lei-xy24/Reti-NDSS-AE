package qcbroadcast

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sort"
	"sync"
	"time"
)

const MaxFutureSlotWindow = 512

// SlotCert represents an agreed or locally observed broadcast quorum certificate for (sender, Slot).
type SlotCert struct {
	Slot   int
	Digest []byte
	QC     *bls.QC
}

func (c SlotCert) Clone() SlotCert {
	var d []byte
	if len(c.Digest) > 0 {
		d = make([]byte, len(c.Digest))
		copy(d, c.Digest)
	}
	return SlotCert{
		Slot:   c.Slot,
		Digest: d,
		QC:     c.QC.Clone(),
	}
}

type ProgressHandler func(certs []SlotCert)

type slotKey struct {
	sender int64
	slot   int
}

type cachedRSTree struct {
	root   []byte
	shards [][]byte
	proofs [][][]byte
}

type QCMode uint8

const (
	// QCModeKOSKBLS uses JUMBO Section V KOSK BLS12-381 multi-signatures with optimistic batch-verify.
	QCModeKOSKBLS QCMode = iota
	// QCModeECDSA uses Dumbo-NG Section 7.1 concatenated (2f+1) ECDSA signatures with per-vote verification.
	QCModeECDSA
)

type qcSlot struct {
	voted           bool
	fixed           bool
	payload         []byte
	payloadDigest   []byte
	committedDigest []byte
	committedQC     *bls.QC
	assembledDigest []byte
	assembledQC     *bls.QC

	voteShares    map[int64][]byte
	qcDone        chan struct{}
	payloadDone   chan struct{}
	payloadClosed bool

	pullRequested bool
	pullShards    map[string][][]byte
	pullCounts    map[string]int
	pullHelpers   map[int64]bool
	helperTree    *cachedRSTree
}

func newQCSlot() *qcSlot {
	return &qcSlot{
		voteShares:  make(map[int64][]byte),
		qcDone:      make(chan struct{}),
		payloadDone: make(chan struct{}),
		pullShards:  make(map[string][][]byte),
		pullCounts:  make(map[string]int),
		pullHelpers: make(map[int64]bool),
	}
}

func (s *qcSlot) markPayloadReadyLocked() {
	s.fixed = true
	if !s.payloadClosed {
		s.payloadClosed = true
		close(s.payloadDone)
	}
}

type outboundQC struct {
	unicast bool
	dest    int64
	msg     message.QCBroadcastMessage
}

// Engine executes n concurrent multi-shot QC-chained transaction broadcasts (Dumbo-NG Fig. 14-15 & JUMBO Section VI-A),
// supporting O(n) messages per slot, piggybacked PrevQC, adaptive RS+Merkle CallHelp/Help, and fairness speed-limit beta.
type Engine struct {
	nodeID       int64
	n            int
	q            quorum.Params
	qcMode       QCMode
	crypto       *cryptolib.Crypto
	transport    communication.Transport
	log          *logging.Logger
	verbose      bool
	fairnessBeta float64

	mu                sync.Mutex
	slots             map[slotKey]*qcSlot
	latestCert        []SlotCert // highest verified QC per sender j in [0..n-1]
	orderedCert       []SlotCert // last MVBA-ordered QC per sender j in [0..n-1]
	contiguousPayload []int      // highest slot k per sender where all payloads (minActiveSlot..k] are stored
	minActiveSlot     []int      // pruned slot watermark per sender
	pendingVoteSlot   []int      // unvoted latest proposal slot per sender awaiting catch-up or fairness window
	knownNonEmptySlot []int      // highest observed non-empty tx slot per sender
	wakeCh            chan struct{}
	onProgress        ProgressHandler
}

func NewEngine(
	nodeID int64,
	n int,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
	verbose bool,
	fairnessBeta float64,
) *Engine {
	return NewEngineWithMode(nodeID, n, QCModeKOSKBLS, crypto, transport, log, verbose, fairnessBeta)
}

func NewEngineWithMode(
	nodeID int64,
	n int,
	mode QCMode,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
	verbose bool,
	fairnessBeta float64,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	if fairnessBeta < 0 || fairnessBeta >= 1 {
		fairnessBeta = 0
	}
	return &Engine{
		nodeID:            nodeID,
		n:                 n,
		q:                 quorum.NewParams(n),
		qcMode:            mode,
		crypto:            crypto,
		transport:         transport,
		log:               log,
		verbose:           verbose,
		fairnessBeta:      fairnessBeta,
		slots:             make(map[slotKey]*qcSlot),
		latestCert:        make([]SlotCert, n),
		orderedCert:       make([]SlotCert, n),
		contiguousPayload: make([]int, n),
		minActiveSlot:     make([]int, n),
		pendingVoteSlot:   make([]int, n),
		knownNonEmptySlot: make([]int, n),
		wakeCh:            make(chan struct{}, 1),
	}
}

func (e *Engine) WakeChan() <-chan struct{} {
	return e.wakeCh
}

func (e *Engine) signalWake() {
	if e.wakeCh == nil {
		return
	}
	select {
	case e.wakeCh <- struct{}{}:
	default:
	}
}

// NeedsIdleCarrierSlot reports whether at least one chain has an unordered non-empty transaction batch
// and this replica must emit an empty carrier slot either to piggyback its own unrevealed PrevQC
// or to contribute 1 progressed certified slot toward the n - f MVBA quorum predicate.
func (e *Engine) NeedsIdleCarrierSlot() bool {
	selfIdx := int(e.nodeID)
	if selfIdx < 0 || selfIdx >= e.n {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	hasUnorderedTx := false
	for j := 0; j < e.n; j++ {
		if e.knownNonEmptySlot[j] > e.orderedCert[j].Slot {
			hasUnorderedTx = true
			break
		}
	}
	if !hasUnorderedTx {
		return false
	}
	if e.latestCert[selfIdx].Slot < e.knownNonEmptySlot[selfIdx] {
		return true
	}
	return e.latestCert[selfIdx].Slot <= e.orderedCert[selfIdx].Slot
}

func (e *Engine) signVote(msg []byte) []byte {
	if e.crypto == nil {
		return nil
	}
	if e.qcMode == QCModeECDSA {
		if e.crypto.ECDSA() == nil {
			return nil
		}
		return e.crypto.ECDSA().Sign(msg)
	}
	if e.crypto.BLS() == nil {
		return nil
	}
	return e.crypto.BLS().Sign(msg)
}

// VerifySlotQC verifies a slot quorum certificate according to the protocol's configured signature scheme.
func (e *Engine) VerifySlotQC(sender int64, slot int, digest []byte, qc *bls.QC) bool {
	if e.crypto == nil || qc == nil || slot <= 0 || len(digest) != sha256.Size {
		return false
	}
	msg := bls.FormatQCBroadcastMsg(sender, slot, digest)
	if e.qcMode == QCModeECDSA {
		if e.crypto.ECDSA() == nil {
			return false
		}
		return e.crypto.ECDSA().VerifyConcatenatedQC(e.n, msg, e.q.QuorumSize(), qc)
	}
	if e.crypto.BLS() == nil {
		return false
	}
	return e.crypto.BLS().VerifyQC(msg, e.q.QuorumSize(), qc)
}

func (e *Engine) SetProgressHandler(fn ProgressHandler) {
	e.mu.Lock()
	e.onProgress = fn
	e.mu.Unlock()
}

func (e *Engine) getOrCreateLocked(k slotKey) *qcSlot {
	sl, ok := e.slots[k]
	if !ok {
		sl = newQCSlot()
		e.slots[k] = sl
	}
	return sl
}

func (e *Engine) dispatch(out []outboundQC) {
	if e.transport == nil {
		return
	}
	for i := range out {
		raw, err := out[i].msg.Serialize()
		if err != nil {
			continue
		}
		if out[i].unicast {
			e.transport.SendTo(out[i].dest, message.ECRBC, raw)
		} else {
			e.transport.Broadcast(message.ECRBC, raw)
		}
	}
}

func (e *Engine) invalidateSlotPayloadLocked(senderIdx int, slot int, sl *qcSlot) {
	sl.payload = nil
	sl.payloadDigest = nil
	sl.fixed = false
	sl.helperTree = nil
	if e.contiguousPayload[senderIdx] >= slot {
		back := slot - 1
		if back < e.minActiveSlot[senderIdx] {
			back = e.minActiveSlot[senderIdx]
		}
		e.contiguousPayload[senderIdx] = back
	}
}

func (e *Engine) advanceContiguousPayloadLocked(senderIdx int) {
	sender := int64(senderIdx)
	cur := e.contiguousPayload[senderIdx]
	if e.minActiveSlot[senderIdx] > cur {
		cur = e.minActiveSlot[senderIdx]
	}
	for {
		next := cur + 1
		sl, ok := e.slots[slotKey{sender: sender, slot: next}]
		if !ok || len(sl.payload) == 0 {
			break
		}
		if len(sl.committedDigest) > 0 && !bytes.Equal(sl.payloadDigest, sl.committedDigest) {
			break
		}
		cur = next
	}
	e.contiguousPayload[senderIdx] = cur
}

// isFairnessHaltedLocked implements JUMBO Section VI-A speed-limit patch:
// delta_j = latestCert[j].Slot - orderedCert[j].Slot; delta = (f+1)-th smallest of {delta_k}.
// Halts voting on chain j when delta_j > 0 and beta * delta_j >= delta.
func (e *Engine) isFairnessHaltedLocked(senderIdx int) bool {
	if e.fairnessBeta <= 0 || senderIdx < 0 || senderIdx >= e.n {
		return false
	}
	dj := e.latestCert[senderIdx].Slot - e.orderedCert[senderIdx].Slot
	if dj <= 0 {
		return false
	}
	deltas := make([]int, e.n)
	for i := 0; i < e.n; i++ {
		d := e.latestCert[i].Slot - e.orderedCert[i].Slot
		if d < 0 {
			d = 0
		}
		deltas[i] = d
	}
	sort.Ints(deltas)
	f := e.q.FSize()
	if f >= len(deltas) {
		return false
	}
	dThreshold := deltas[f]
	return e.fairnessBeta*float64(dj) >= float64(dThreshold)-1e-9
}

func (e *Engine) recordCertifiedSlotLocked(sender int64, slot int, digest []byte, qc *bls.QC) bool {
	sIdx := int(sender)
	if sIdx < 0 || sIdx >= e.n || slot <= 0 || len(digest) != sha256.Size || qc == nil {
		return false
	}
	if slot <= e.minActiveSlot[sIdx] {
		if slot > e.latestCert[sIdx].Slot {
			dCopy := make([]byte, len(digest))
			copy(dCopy, digest)
			e.latestCert[sIdx] = SlotCert{Slot: slot, Digest: dCopy, QC: qc.Clone()}
			return true
		}
		return false
	}

	sl := e.getOrCreateLocked(slotKey{sender: sender, slot: slot})
	wasCertified := sl.committedQC != nil
	if !wasCertified {
		dCopy := make([]byte, len(digest))
		copy(dCopy, digest)
		sl.committedDigest = dCopy
		sl.committedQC = qc.Clone()
	}
	if len(sl.payload) > 0 {
		if bytes.Equal(sl.payloadDigest, sl.committedDigest) {
			sl.markPayloadReadyLocked()
		} else {
			// Discard uncertified equivocated payload so Pull fetches the true QC-certified batch.
			e.invalidateSlotPayloadLocked(sIdx, slot, sl)
		}
	}
	e.advanceContiguousPayloadLocked(sIdx)

	progressed := false
	if slot > e.latestCert[sIdx].Slot {
		dCopy := make([]byte, len(digest))
		copy(dCopy, digest)
		e.latestCert[sIdx] = SlotCert{Slot: slot, Digest: dCopy, QC: qc.Clone()}
		progressed = true
	}
	return progressed
}

func (e *Engine) snapshotCertsLocked() []SlotCert {
	snap := make([]SlotCert, e.n)
	for i := 0; i < e.n; i++ {
		snap[i] = e.latestCert[i].Clone()
	}
	return snap
}

// BuildProposalSnapshot checks whether at least n - f chains have progressed beyond ordered,
// applying fairnessBeta capping (when > 0) using stored verified per-slot QCs.
func (e *Engine) BuildProposalSnapshot(ordered []int) ([]SlotCert, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if len(ordered) < e.n {
		return nil, false
	}
	deltas := make([]int, e.n)
	inc := 0
	for i := 0; i < e.n; i++ {
		effSlot := e.latestCert[i].Slot
		if e.qcMode == QCModeKOSKBLS && effSlot < ordered[i] && e.orderedCert[i].Slot >= ordered[i] {
			effSlot = ordered[i]
		}
		if effSlot < ordered[i] {
			return nil, false
		}
		d := effSlot - ordered[i]
		deltas[i] = d
		if d > 0 {
			inc++
		}
	}
	if inc < e.q.QuorumSize() {
		return nil, false
	}

	out := make([]SlotCert, e.n)
	for i := 0; i < e.n; i++ {
		target := e.latestCert[i].Slot
		if e.qcMode == QCModeKOSKBLS && target < ordered[i] && e.orderedCert[i].Slot >= ordered[i] {
			target = ordered[i]
		}
		cert, ok := e.findHighestCertAtOrBelowLocked(i, target, ordered[i])
		if !ok {
			return nil, false
		}
		out[i] = cert
	}

	if e.fairnessBeta > 0 {
		for {
			curDeltas := make([]int, e.n)
			incNow := 0
			maxD := 0
			for i := 0; i < e.n; i++ {
				d := out[i].Slot - ordered[i]
				curDeltas[i] = d
				if d > 0 {
					incNow++
					if d > maxD {
						maxD = d
					}
				}
			}
			if incNow < e.q.QuorumSize() {
				return nil, false
			}
			sort.Ints(curDeltas)
			f := e.q.FSize()
			if f >= len(curDeltas) || e.fairnessBeta*float64(maxD) <= float64(curDeltas[f])+1e-9 {
				break
			}
			maxCap := int(math.Floor(float64(curDeltas[f])/e.fairnessBeta + 1e-9))
			if maxCap < 1 {
				return nil, false
			}
			changed := false
			for i := 0; i < e.n; i++ {
				if out[i].Slot-ordered[i] > maxCap {
					cert, ok := e.findHighestCertAtOrBelowLocked(i, ordered[i]+maxCap, ordered[i])
					if !ok {
						return nil, false
					}
					out[i] = cert
					changed = true
				}
			}
			if !changed {
				return nil, false
			}
		}
	}

	finalInc := 0
	for i := 0; i < e.n; i++ {
		if out[i].Slot > ordered[i] {
			finalInc++
		}
	}
	if finalInc < e.q.QuorumSize() {
		return nil, false
	}
	return out, true
}

func (e *Engine) findHighestCertAtOrBelowLocked(senderIdx int, targetSlot int, floorSlot int) (SlotCert, bool) {
	if targetSlot == e.latestCert[senderIdx].Slot && (targetSlot == 0 || e.latestCert[senderIdx].QC != nil) {
		return e.latestCert[senderIdx].Clone(), true
	}
	sender := int64(senderIdx)
	for s := targetSlot; s > floorSlot; s-- {
		if sl, ok := e.slots[slotKey{sender: sender, slot: s}]; ok && sl.committedQC != nil && len(sl.committedDigest) == sha256.Size {
			return SlotCert{
				Slot:   s,
				Digest: utils.CopyBytes(sl.committedDigest),
				QC:     sl.committedQC.Clone(),
			}, true
		}
	}
	if floorSlot == 0 {
		return SlotCert{Slot: 0}, true
	}
	if sl, ok := e.slots[slotKey{sender: sender, slot: floorSlot}]; ok && sl.committedQC != nil {
		return SlotCert{
			Slot:   floorSlot,
			Digest: utils.CopyBytes(sl.committedDigest),
			QC:     sl.committedQC.Clone(),
		}, true
	}
	if e.orderedCert[senderIdx].Slot >= floorSlot && (e.qcMode == QCModeKOSKBLS || e.orderedCert[senderIdx].QC != nil) {
		if e.orderedCert[senderIdx].Slot == floorSlot {
			return e.orderedCert[senderIdx].Clone(), true
		}
		return SlotCert{Slot: floorSlot}, true
	}
	return SlotCert{}, false
}

// BroadcastSlotAndWait proposes `payload` at `slot` on this replica's own broadcast chain
// (piggybacking QC_{nodeID, slot-1} when slot > 1) and collects 2f+1 unicast votes to assemble QC_{nodeID, slot},
// strictly following Dumbo-NG Fig. 14 lines 71-76 & JUMBO Section VI-A (no extra QCBC_NOTIFY broadcast).
func (e *Engine) BroadcastSlotAndWait(ctx context.Context, slot int, payload []byte) error {
	if slot <= 0 || len(payload) == 0 {
		return fmt.Errorf("invalid QC broadcast slot=%d len=%d", slot, len(payload))
	}
	if e.crypto == nil || (e.qcMode == QCModeECDSA && e.crypto.ECDSA() == nil) || (e.qcMode == QCModeKOSKBLS && e.crypto.BLS() == nil) {
		return fmt.Errorf("QC keystore not initialized")
	}

	digest := cryptolib.GenHash(payload)
	payCopy := utils.CopyBytes(payload)

	var prevDigest []byte
	var prevQC *bls.QC
	var notifySnap []SlotCert
	var progressFn ProgressHandler

	e.mu.Lock()
	if len(payCopy) > 1 && slot > e.knownNonEmptySlot[int(e.nodeID)] {
		e.knownNonEmptySlot[int(e.nodeID)] = slot
	}
	if slot > 1 {
		prevSL, ok := e.slots[slotKey{sender: e.nodeID, slot: slot - 1}]
		if ok && prevSL.assembledQC != nil {
			prevDigest = utils.CopyBytes(prevSL.assembledDigest)
			prevQC = prevSL.assembledQC.Clone()
		} else if ok && prevSL.committedQC != nil {
			prevDigest = utils.CopyBytes(prevSL.committedDigest)
			prevQC = prevSL.committedQC.Clone()
		} else if e.latestCert[int(e.nodeID)].Slot == slot-1 && e.latestCert[int(e.nodeID)].QC != nil {
			prevDigest = utils.CopyBytes(e.latestCert[int(e.nodeID)].Digest)
			prevQC = e.latestCert[int(e.nodeID)].QC.Clone()
		} else {
			e.mu.Unlock()
			return fmt.Errorf("cannot propose slot %d before slot %d has a QC", slot, slot-1)
		}
		if e.recordCertifiedSlotLocked(e.nodeID, slot-1, prevDigest, prevQC) && e.onProgress != nil {
			progressFn = e.onProgress
			notifySnap = e.snapshotCertsLocked()
		}
	}
	sl := e.getOrCreateLocked(slotKey{sender: e.nodeID, slot: slot})
	sl.payload = payCopy
	sl.payloadDigest = digest
	e.advanceContiguousPayloadLocked(int(e.nodeID))
	doneCh := sl.qcDone
	e.mu.Unlock()

	if progressFn != nil {
		progressFn(notifySnap)
	}

	propMsg := message.QCBroadcastMessage{
		Mtype:           message.QCBC_PROPOSAL,
		Source:          e.nodeID,
		BroadcastSender: e.nodeID,
		Slot:            slot,
		Digest:          digest,
		PrevDigest:      prevDigest,
		PrevQC:          prevQC,
		Payload:         payCopy,
	}
	raw, err := propMsg.Serialize()
	if err != nil {
		return err
	}
	e.transport.Broadcast(message.ECRBC, raw)

	select {
	case <-doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) tryMakePullReqLocked(sender int64, slot int, carryQC *bls.QC, force bool) (outboundQC, bool) {
	sIdx := int(sender)
	if slot <= e.minActiveSlot[sIdx] {
		return outboundQC{}, false
	}
	sl := e.getOrCreateLocked(slotKey{sender: sender, slot: slot})
	if sl.payloadClosed || (sl.pullRequested && !force) {
		return outboundQC{}, false
	}
	sl.pullRequested = true
	qcToCarry := carryQC.Clone()
	if qcToCarry == nil && sl.committedQC != nil {
		qcToCarry = sl.committedQC.Clone()
	}
	return outboundQC{
		msg: message.QCBroadcastMessage{
			Mtype:           message.QCBC_PULL_REQ,
			Source:          e.nodeID,
			BroadcastSender: sender,
			Slot:            slot,
			Digest:          utils.CopyBytes(sl.committedDigest),
			QC:              qcToCarry,
		},
	}, true
}

func (e *Engine) tryVoteChainLocked(senderIdx int) (outboundQC, bool) {
	if senderIdx < 0 || senderIdx >= e.n {
		return outboundQC{}, false
	}
	s := e.pendingVoteSlot[senderIdx]
	if s <= 0 || s <= e.minActiveSlot[senderIdx] {
		return outboundQC{}, false
	}
	if e.isFairnessHaltedLocked(senderIdx) {
		return outboundQC{}, false
	}
	sender := int64(senderIdx)
	sl, ok := e.slots[slotKey{sender: sender, slot: s}]
	if !ok || sl.voted || len(sl.payload) == 0 || len(sl.payloadDigest) != sha256.Size {
		return outboundQC{}, false
	}
	// Dumbo-NG Fig. 14 & Footnote 6: only vote on slot s once all precedent slots 1..s-1 are stored locally!
	if s > 1 && e.contiguousPayload[senderIdx] < s-1 {
		return outboundQC{}, false
	}
	share := e.signVote(bls.FormatQCBroadcastMsg(sender, s, sl.payloadDigest))
	if len(share) == 0 {
		return outboundQC{}, false
	}
	sl.voted = true
	e.pendingVoteSlot[senderIdx] = 0
	return outboundQC{
		unicast: true,
		dest:    sender,
		msg: message.QCBroadcastMessage{
			Mtype:           message.QCBC_VOTE,
			Source:          e.nodeID,
			BroadcastSender: sender,
			Slot:            s,
			Digest:          utils.CopyBytes(sl.payloadDigest),
			SigShare:        share,
		},
	}, true
}

func (e *Engine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeQCBroadcastMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Source < 0 || int(msg.Source) >= e.n || msg.BroadcastSender < 0 || int(msg.BroadcastSender) >= e.n || msg.Slot <= 0 {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid QCBroadcast MAC from node %d", msg.Source))
		return
	}

	switch msg.Mtype {
	case message.QCBC_PROPOSAL:
		e.handleProposal(msg)
	case message.QCBC_VOTE:
		e.handleVote(msg)
	case message.QCBC_PULL_REQ:
		e.handlePullReq(msg)
	case message.QCBC_PULL_RESP:
		e.handlePullResp(msg)
	}
}

func (e *Engine) handleProposal(msg message.QCBroadcastMessage) {
	if msg.Source != msg.BroadcastSender || len(msg.Payload) == 0 {
		return
	}
	computedDigest := cryptolib.GenHash(msg.Payload)
	if len(msg.Digest) > 0 && !bytes.Equal(computedDigest, msg.Digest) {
		return
	}

	sIdx := int(msg.BroadcastSender)
	e.mu.Lock()
	if msg.Slot <= e.minActiveSlot[sIdx] || msg.Slot > e.orderedCert[sIdx].Slot+MaxFutureSlotWindow {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	if msg.Slot > 1 {
		if len(msg.PrevDigest) != sha256.Size || msg.PrevQC == nil {
			return
		}
		if !e.VerifySlotQC(msg.BroadcastSender, msg.Slot-1, msg.PrevDigest, msg.PrevQC) {
			return
		}
	}

	var out []outboundQC
	var notifySnap []SlotCert
	var progressFn ProgressHandler
	var wokeNonEmpty bool

	e.mu.Lock()
	if msg.Slot <= e.minActiveSlot[sIdx] {
		e.mu.Unlock()
		return
	}
	if len(msg.Payload) > 1 && msg.Slot > e.knownNonEmptySlot[sIdx] {
		e.knownNonEmptySlot[sIdx] = msg.Slot
		wokeNonEmpty = true
	}
	progressed := false
	if msg.Slot > 1 && msg.PrevQC != nil {
		if e.recordCertifiedSlotLocked(msg.BroadcastSender, msg.Slot-1, msg.PrevDigest, msg.PrevQC) {
			progressed = true
		}
	}

	sl := e.getOrCreateLocked(slotKey{sender: msg.BroadcastSender, slot: msg.Slot})
	if len(sl.payload) == 0 {
		if len(sl.committedDigest) == 0 || bytes.Equal(sl.committedDigest, computedDigest) {
			sl.payload = utils.CopyBytes(msg.Payload)
			sl.payloadDigest = computedDigest
			if len(sl.committedDigest) > 0 {
				sl.markPayloadReadyLocked()
			}
		}
	}
	e.advanceContiguousPayloadLocked(sIdx)

	// Trigger CallHelp pull for any missing precedent slots 1..msg.Slot-1 (Dumbo-NG Fig. 14 lines 89-91).
	if msg.Slot > 1 && e.contiguousPayload[sIdx] < msg.Slot-1 {
		startMiss := e.contiguousPayload[sIdx] + 1
		if e.minActiveSlot[sIdx]+1 > startMiss {
			startMiss = e.minActiveSlot[sIdx] + 1
		}
		for k := startMiss; k <= msg.Slot-1; k++ {
			var carry *bls.QC
			if k == msg.Slot-1 {
				carry = msg.PrevQC
			}
			if pullOut, ok := e.tryMakePullReqLocked(msg.BroadcastSender, k, carry, false); ok {
				out = append(out, pullOut)
			}
		}
	}

	if !sl.voted && msg.Slot > e.pendingVoteSlot[sIdx] {
		e.pendingVoteSlot[sIdx] = msg.Slot
	}
	if voteOut, ok := e.tryVoteChainLocked(sIdx); ok {
		out = append(out, voteOut)
	}
	// When a slower chain's PrevQC advances, fairness speed-limit on faster chains may lift (JUMBO Section VI-A).
	if progressed && e.fairnessBeta > 0 {
		for j := 0; j < e.n; j++ {
			if j == sIdx {
				continue
			}
			if voteOut, ok := e.tryVoteChainLocked(j); ok {
				out = append(out, voteOut)
			}
		}
	}

	if progressed && e.onProgress != nil {
		progressFn = e.onProgress
		notifySnap = e.snapshotCertsLocked()
	}
	e.mu.Unlock()

	e.dispatch(out)
	if wokeNonEmpty || progressed {
		e.signalWake()
	}
	if progressFn != nil {
		progressFn(notifySnap)
	}
}

func (e *Engine) handleVote(msg message.QCBroadcastMessage) {
	if msg.BroadcastSender != e.nodeID || len(msg.SigShare) == 0 || len(msg.Digest) != sha256.Size {
		return
	}
	if e.qcMode == QCModeKOSKBLS {
		blsKS := e.crypto.BLS()
		if blsKS == nil || len(msg.SigShare) != bls.SigSize || blsKS.IsBlocked(msg.Source) {
			return
		}
	} else {
		// Dumbo-NG Fig. 14 line 75: individually verify each incoming ECDSA vote share upon receipt.
		ecdsaKS := e.crypto.ECDSA()
		if ecdsaKS == nil || !ecdsaKS.Verify(msg.Source, bls.FormatQCBroadcastMsg(e.nodeID, msg.Slot, msg.Digest), msg.SigShare) {
			return
		}
	}

	k := slotKey{sender: e.nodeID, slot: msg.Slot}
	e.mu.Lock()
	if msg.Slot <= e.minActiveSlot[int(e.nodeID)] {
		e.mu.Unlock()
		return
	}
	sl := e.getOrCreateLocked(k)
	if sl.assembledQC != nil {
		e.mu.Unlock()
		return
	}
	if len(sl.payloadDigest) > 0 && !bytes.Equal(sl.payloadDigest, msg.Digest) {
		e.mu.Unlock()
		return
	}
	if _, dup := sl.voteShares[msg.Source]; dup {
		e.mu.Unlock()
		return
	}
	sl.voteShares[msg.Source] = utils.CopyBytes(msg.SigShare)
	if len(sl.payloadDigest) == 0 || len(sl.voteShares) < e.q.QuorumSize() {
		e.mu.Unlock()
		return
	}
	sharesSnap := make(map[int64][]byte, len(sl.voteShares))
	for id, s := range sl.voteShares {
		sharesSnap[id] = s
	}
	digestSnap := utils.CopyBytes(sl.payloadDigest)
	e.mu.Unlock()

	var qc *bls.QC
	var evicted []int64
	var ok bool
	if e.qcMode == QCModeECDSA {
		qc, ok = e.crypto.ECDSA().ConcatenateQC(e.n, e.q.QuorumSize(), sharesSnap)
	} else {
		qc, evicted, ok = e.crypto.BLS().TryAggregateQC(bls.FormatQCBroadcastMsg(e.nodeID, msg.Slot, digestSnap), e.q.QuorumSize(), sharesSnap)
	}

	e.mu.Lock()
	sl = e.getOrCreateLocked(k)
	for _, bad := range evicted {
		delete(sl.voteShares, bad)
	}
	if ok && sl.assembledQC == nil {
		sl.voteShares = nil
		sl.assembledDigest = digestSnap
		sl.assembledQC = qc
		if len(sl.committedDigest) == 0 {
			sl.committedDigest = utils.CopyBytes(digestSnap)
			sl.committedQC = qc.Clone()
		}
		if len(sl.payload) > 0 && bytes.Equal(sl.payloadDigest, sl.committedDigest) {
			sl.markPayloadReadyLocked()
		}
		close(sl.qcDone)
	}
	e.mu.Unlock()
}

// RegisterCommittedCert records an MVBA-agreed certificate (sender, slot, digest, [qc]) so subsequent
// WaitOrPullPayload calls know the exact certified digest even if this replica missed earlier QC_NOTIFYs.
// Note: in JUMBO, individual QCs across chains are compressed into a verified cross-QC AggSig, so cert.QC may be nil.
func (e *Engine) RegisterCommittedCert(sender int64, cert SlotCert) {
	if cert.Slot <= 0 || len(cert.Digest) != sha256.Size {
		return
	}
	if cert.QC != nil {
		var notifySnap []SlotCert
		var progressFn ProgressHandler

		e.mu.Lock()
		progressed := e.recordCertifiedSlotLocked(sender, cert.Slot, cert.Digest, cert.QC)
		if progressed && e.onProgress != nil {
			progressFn = e.onProgress
			notifySnap = e.snapshotCertsLocked()
		}
		e.mu.Unlock()

		if progressFn != nil {
			progressFn(notifySnap)
		}
		return
	}

	sIdx := int(sender)
	e.mu.Lock()
	if sIdx >= 0 && sIdx < e.n && cert.Slot > e.minActiveSlot[sIdx] {
		sl := e.getOrCreateLocked(slotKey{sender: sender, slot: cert.Slot})
		if len(sl.committedDigest) == 0 {
			sl.committedDigest = utils.CopyBytes(cert.Digest)
		}
		if len(sl.payload) > 0 {
			if bytes.Equal(sl.payloadDigest, sl.committedDigest) {
				sl.markPayloadReadyLocked()
			} else {
				e.invalidateSlotPayloadLocked(sIdx, cert.Slot, sl)
			}
		}
		e.advanceContiguousPayloadLocked(sIdx)
	}
	e.mu.Unlock()
}

// WaitOrPullPayload returns the fixed transaction batch for (sender, slot), triggering adaptive RS+Merkle
// CallHelp/Help recovery if the batch is not yet locally available.
func (e *Engine) WaitOrPullPayload(ctx context.Context, sender int64, slot int) ([]byte, error) {
	sIdx := int(sender)
	if sIdx < 0 || sIdx >= e.n || slot <= 0 {
		return nil, fmt.Errorf("invalid WaitOrPullPayload (%d, %d)", sender, slot)
	}

	var out []outboundQC
	var doneCh chan struct{}

	e.mu.Lock()
	if slot <= e.minActiveSlot[sIdx] {
		e.mu.Unlock()
		return nil, fmt.Errorf("QC broadcast slot (%d, %d) already pruned", sender, slot)
	}
	sl := e.getOrCreateLocked(slotKey{sender: sender, slot: slot})
	// Only mark a cached slot fixed when its local payload matches a verified slot commitment.
	if !sl.payloadClosed && len(sl.payload) > 0 && len(sl.committedDigest) == sha256.Size && bytes.Equal(sl.payloadDigest, sl.committedDigest) {
		sl.markPayloadReadyLocked()
	}
	if sl.fixed && sl.payloadClosed && len(sl.payload) > 0 {
		cp := utils.CopyBytes(sl.payload)
		e.mu.Unlock()
		return cp, nil
	}
	if pullOut, ok := e.tryMakePullReqLocked(sender, slot, sl.committedQC, false); ok {
		out = append(out, pullOut)
	}
	doneCh = sl.payloadDone
	e.mu.Unlock()

	e.dispatch(out)

	retryInterval := 200 * time.Millisecond
	if communication.IsInMemoryTransport(e.transport) {
		retryInterval = 35 * time.Millisecond
	}
	retryTicker := time.NewTicker(retryInterval)
	defer retryTicker.Stop()

	for {
		select {
		case <-doneCh:
			e.mu.Lock()
			var cp []byte
			if curSL, ok := e.slots[slotKey{sender: sender, slot: slot}]; ok && len(curSL.payload) > 0 {
				cp = utils.CopyBytes(curSL.payload)
			}
			e.mu.Unlock()
			return cp, nil
		case <-retryTicker.C:
			var retryOut []outboundQC
			e.mu.Lock()
			if curSL, ok := e.slots[slotKey{sender: sender, slot: slot}]; ok && !curSL.payloadClosed {
				if pullOut, ok2 := e.tryMakePullReqLocked(sender, slot, curSL.committedQC, true); ok2 {
					retryOut = append(retryOut, pullOut)
				}
			}
			e.mu.Unlock()
			e.dispatch(retryOut)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (e *Engine) handlePullReq(msg message.QCBroadcastMessage) {
	// Dumbo-NG Fig. 15 lines 145-146: if CALLHELP carries a valid QC_{j,k} matching our latest received TX_{j,k}, fix it!
	if msg.QC != nil {
		e.mu.Lock()
		sl, exists := e.slots[slotKey{sender: msg.BroadcastSender, slot: msg.Slot}]
		var candDigest []byte
		if exists && !sl.fixed && len(sl.payload) > 0 {
			candDigest = utils.CopyBytes(sl.payloadDigest)
		}
		e.mu.Unlock()
		if len(candDigest) == sha256.Size &&
			e.VerifySlotQC(msg.BroadcastSender, msg.Slot, candDigest, msg.QC) {
			e.mu.Lock()
			e.recordCertifiedSlotLocked(msg.BroadcastSender, msg.Slot, candDigest, msg.QC)
			e.mu.Unlock()
		}
	}

	e.mu.Lock()
	sl, exists := e.slots[slotKey{sender: msg.BroadcastSender, slot: msg.Slot}]
	if !exists || len(sl.payload) == 0 {
		e.mu.Unlock()
		return
	}
	// Serve only if this slot is already cryptographically fixed locally, or if the requester asks
	// for a specific 32-byte committed digest matching our local payload (unicast to requester only).
	reqDigestMatch := len(msg.Digest) == sha256.Size && bytes.Equal(sl.payloadDigest, msg.Digest)
	fixedMatch := sl.fixed && len(sl.committedDigest) == sha256.Size && bytes.Equal(sl.payloadDigest, sl.committedDigest) &&
		(len(msg.Digest) == 0 || bytes.Equal(sl.committedDigest, msg.Digest))
	canServe := fixedMatch || (reqDigestMatch && (len(sl.committedDigest) == 0 || bytes.Equal(sl.committedDigest, msg.Digest)))
	if !canServe {
		e.mu.Unlock()
		return
	}
	tree := sl.helperTree
	payCopy := utils.CopyBytes(sl.payload)
	digCopy := utils.CopyBytes(sl.payloadDigest)
	e.mu.Unlock()

	if tree == nil {
		dataShards := e.q.SQuorumSize()
		shards, ok := ecrbc.ErasureEncoding(payCopy, dataShards, e.n)
		if !ok {
			return
		}
		root, proofs := cryptolib.BuildMerkleTree(shards)
		tree = &cachedRSTree{root: root, shards: shards, proofs: proofs}
		e.mu.Lock()
		if curSL, ok := e.slots[slotKey{sender: msg.BroadcastSender, slot: msg.Slot}]; ok && curSL.helperTree == nil {
			curSL.helperTree = tree
		}
		e.mu.Unlock()
	}

	selfIdx := int(e.nodeID)
	if selfIdx < 0 || selfIdx >= len(tree.shards) {
		return
	}
	frag := message.FragMessage{
		RawData:      tree.shards[selfIdx],
		MerkleBranch: tree.proofs[selfIdx],
	}
	fragRaw, err := frag.Serialize()
	if err != nil {
		return
	}
	e.dispatch([]outboundQC{{
		unicast: true,
		dest:    msg.Source,
		msg: message.QCBroadcastMessage{
			Mtype:           message.QCBC_PULL_RESP,
			Source:          e.nodeID,
			BroadcastSender: msg.BroadcastSender,
			Slot:            msg.Slot,
			Digest:          digCopy,
			Root:            tree.root,
			Payload:         fragRaw,
		},
	}})
}

func (e *Engine) handlePullResp(msg message.QCBroadcastMessage) {
	if len(msg.Root) != sha256.Size || len(msg.Payload) == 0 {
		return
	}
	frag, err := message.DeserializeFragMessage(msg.Payload)
	if err != nil || len(frag.RawData) == 0 {
		return
	}
	if !cryptolib.VerifyMerkleProof(msg.Root, int(msg.Source), e.n, frag.RawData, frag.MerkleBranch) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[QCBroadcast Security] invalid Merkle proof in PULL_RESP from node %d", msg.Source))
		return
	}

	sIdx := int(msg.BroadcastSender)
	k := slotKey{sender: msg.BroadcastSender, slot: msg.Slot}
	dataShards := e.q.SQuorumSize()

	e.mu.Lock()
	if msg.Slot <= e.minActiveSlot[sIdx] {
		e.mu.Unlock()
		return
	}
	sl, ok := e.slots[k]
	if !ok || sl.payloadClosed || !sl.pullRequested {
		e.mu.Unlock()
		return
	}
	// Note: one helper can respond once per slot.
	if sl.pullHelpers[msg.Source] {
		e.mu.Unlock()
		return
	}
	sl.pullHelpers[msg.Source] = true

	rKey := string(msg.Root)
	row := sl.pullShards[rKey]
	if row == nil {
		row = make([][]byte, e.n)
		sl.pullShards[rKey] = row
	}
	if row[int(msg.Source)] == nil {
		row[int(msg.Source)] = utils.CopyBytes(frag.RawData)
		sl.pullCounts[rKey]++
	}
	if sl.pullCounts[rKey] < dataShards {
		e.mu.Unlock()
		return
	}

	shardsSnap := make([][]byte, e.n)
	for i := 0; i < e.n; i++ {
		if row[i] != nil {
			shardsSnap[i] = utils.CopyBytes(row[i])
		}
	}
	expectedDigest := utils.CopyBytes(sl.committedDigest)
	expectedRoot := utils.CopyBytes(msg.Root)
	e.mu.Unlock()

	reconstructedShards, decoded, decOK := ecrbc.DecodeData(shardsSnap, dataShards, e.n)
	if !decOK {
		return
	}
	// Dumbo-NG Lemma E.2: verify recomputed Merkle root over all n reconstructed shards matches expectedRoot!
	recomputedRoot, _ := cryptolib.BuildMerkleTree(reconstructedShards)
	if !bytes.Equal(recomputedRoot, expectedRoot) {
		return
	}
	decDigest := cryptolib.GenHash(decoded)
	if len(expectedDigest) == sha256.Size && !bytes.Equal(decDigest, expectedDigest) {
		return
	}

	var out []outboundQC
	e.mu.Lock()
	if msg.Slot > e.minActiveSlot[sIdx] {
		sl = e.getOrCreateLocked(k)
		if !sl.payloadClosed {
			if len(sl.committedDigest) == sha256.Size && !bytes.Equal(decDigest, sl.committedDigest) {
				e.mu.Unlock()
				return
			}
			if len(sl.committedDigest) == 0 {
				sl.committedDigest = utils.CopyBytes(decDigest)
			}
			sl.payload = decoded
			sl.payloadDigest = decDigest
			sl.pullShards = nil
			sl.markPayloadReadyLocked()
			e.advanceContiguousPayloadLocked(sIdx)
			if voteOut, ok := e.tryVoteChainLocked(sIdx); ok {
				out = append(out, voteOut)
			}
		}
	}
	e.mu.Unlock()

	e.dispatch(out)
	e.signalWake()
}

// UpdateOrderedAndPrune updates the last MVBA-ordered certificates, re-checks fairness-halted votes,
// and prunes committed slot states older than keepSlots behind ordered.
func (e *Engine) UpdateOrderedAndPrune(orderedCerts []SlotCert, keepSlots int) {
	var out []outboundQC

	e.mu.Lock()
	for i := 0; i < e.n && i < len(orderedCerts); i++ {
		if orderedCerts[i].Slot > e.orderedCert[i].Slot {
			e.orderedCert[i] = orderedCerts[i].Clone()
			if orderedCerts[i].Slot > e.latestCert[i].Slot && orderedCerts[i].QC != nil {
				e.latestCert[i] = orderedCerts[i].Clone()
			}
		}
		pruneBelow := e.orderedCert[i].Slot - keepSlots
		if pruneBelow > e.minActiveSlot[i] {
			for s := e.minActiveSlot[i] + 1; s <= pruneBelow; s++ {
				delete(e.slots, slotKey{sender: int64(i), slot: s})
			}
			e.minActiveSlot[i] = pruneBelow
			if e.contiguousPayload[i] < pruneBelow {
				e.contiguousPayload[i] = pruneBelow
			}
		}
	}
	if e.fairnessBeta > 0 {
		for j := 0; j < e.n; j++ {
			if voteOut, ok := e.tryVoteChainLocked(j); ok {
				out = append(out, voteOut)
			}
		}
	}
	e.mu.Unlock()

	e.dispatch(out)
	e.signalWake()
}
