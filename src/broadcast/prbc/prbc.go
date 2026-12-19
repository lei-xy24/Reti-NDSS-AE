package prbc

import (
	"context"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
)

type prbcSlot struct {
	doneSent   bool
	doneShares map[int64][]byte
	finishQC   *bls.QC
}

type epochState struct {
	slots         map[int64]*prbcSlot
	finishedCount int
}

// Engine implements Dumbo Algorithm 2 Provable Reliable Broadcast (PRBC) over ECRBC + Boldyreva (f+1, n) threshold BLS signatures.
type Engine struct {
	nodeID    int64
	n         int
	members   []int
	memberIdx map[int64]int
	q         quorum.Params
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	mu             sync.Mutex
	cond           *sync.Cond
	epochs         map[int]*epochState
	minActiveEpoch int
}

func NewEngine(
	nodeID int64,
	n int,
	members []int,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	mIdx := make(map[int64]int, len(members))
	for idx, m := range members {
		mIdx[int64(m)] = idx
	}
	e := &Engine{
		nodeID:    nodeID,
		n:         n,
		members:   members,
		memberIdx: mIdx,
		q:         quorum.NewParams(n),
		crypto:    crypto,
		transport: transport,
		log:       log,
		epochs:    make(map[int]*epochState),
	}
	e.cond = sync.NewCond(&e.mu)
	return e
}

func (e *Engine) getEpochLocked(ep int) *epochState {
	st, ok := e.epochs[ep]
	if !ok {
		st = &epochState{
			slots: make(map[int64]*prbcSlot, e.n),
		}
		e.epochs[ep] = st
	}
	return st
}

func (e *Engine) getSlotLocked(ep int, sender int64) (*epochState, *prbcSlot) {
	est := e.getEpochLocked(ep)
	sl, ok := est.slots[sender]
	if !ok {
		sl = &prbcSlot{
			doneShares: make(map[int64][]byte),
		}
		est.slots[sender] = sl
	}
	return est, sl
}

// OnRBCDeliver is invoked when the underlying ECRBC instance for (ep, sender) delivers locally (Dumbo Alg. 2 lines 5-7).
func (e *Engine) OnRBCDeliver(ep int, sender int64) {
	if ep <= 0 {
		return
	}
	if _, ok := e.memberIdx[sender]; !ok {
		return
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	_, sl := e.getSlotLocked(ep, sender)
	if sl.doneSent {
		e.mu.Unlock()
		return
	}
	sl.doneSent = true
	e.mu.Unlock()

	signPayload := bls.FormatPRBCDoneMsg(ep, sender, nil)
	share := blsKS.ThreshSignShare(e.q.SQuorumSize(), signPayload)
	if len(share) == 0 {
		return
	}

	msg := message.PBMessage{
		Mtype:    message.PRBC_DONE,
		Epoch:    ep,
		Source:   e.nodeID,
		Sender:   sender,
		SigShare: share,
	}
	raw, err := msg.Serialize()
	if err == nil {
		e.transport.Broadcast(message.RBC, raw)
	}
	e.handleDone(msg)
}

func (e *Engine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializePBMessage(env.Msg)
	if err != nil {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid PRBC MAC from node %d", msg.Source))
		return
	}
	if msg.Mtype == message.PRBC_DONE {
		e.handleDone(msg)
	}
}

func (e *Engine) handleDone(msg message.PBMessage) {
	if msg.Epoch <= 0 || len(msg.SigShare) != bls.SigSize {
		return
	}
	if msg.Source < 0 || int(msg.Source) >= e.n {
		return
	}
	if _, ok := e.memberIdx[msg.Sender]; !ok {
		return
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	_, sl := e.getSlotLocked(msg.Epoch, msg.Sender)
	if sl.finishQC != nil {
		e.mu.Unlock()
		return
	}
	if _, dup := sl.doneShares[msg.Source]; dup {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	threshold := e.q.SQuorumSize() // f + 1 (Dumbo Alg. 2 lines 9-11)
	signPayload := bls.FormatPRBCDoneMsg(msg.Epoch, msg.Sender, nil)
	if !blsKS.ThreshVerifyShare(threshold, msg.Source, signPayload, msg.SigShare) {
		return
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	_, sl = e.getSlotLocked(msg.Epoch, msg.Sender)
	if sl.finishQC != nil {
		e.mu.Unlock()
		return
	}
	if _, dup := sl.doneShares[msg.Source]; dup {
		e.mu.Unlock()
		return
	}
	shCopy := make([]byte, len(msg.SigShare))
	copy(shCopy, msg.SigShare)
	sl.doneShares[msg.Source] = shCopy

	if len(sl.doneShares) < threshold {
		e.mu.Unlock()
		return
	}
	sharesSnap := make(map[int64][]byte, len(sl.doneShares))
	for id, s := range sl.doneShares {
		sharesSnap[id] = s
	}
	e.mu.Unlock()

	qc, ok := blsKS.ThreshCombine(threshold, signPayload, sharesSnap)

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est, sl := e.getSlotLocked(msg.Epoch, msg.Sender)
	if ok && sl.finishQC == nil {
		sl.finishQC = qc
		sl.doneShares = nil
		est.finishedCount++
		e.cond.Broadcast()
	}
	e.mu.Unlock()
}

// WaitQuorumFinishes blocks until at least n - f PRBC instances in epoch ep have produced a (f+1) Finish QC
// and returns an n-element slice W of QCs aligned with e.members (Dumbo Alg. 3 lines 8-9).
func (e *Engine) WaitQuorumFinishes(ctx context.Context, ep int) ([]*bls.QC, error) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			e.mu.Lock()
			e.cond.Broadcast()
			e.mu.Unlock()
		case <-done:
		}
	}()
	defer close(done)

	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
			return nil, fmt.Errorf("stale PRBC epoch %d", ep)
		}
		est := e.getEpochLocked(ep)
		if est.finishedCount >= e.q.QuorumSize() {
			out := make([]*bls.QC, e.n)
			for idx, m := range e.members {
				if idx < e.n {
					if sl, ok := est.slots[int64(m)]; ok && sl.finishQC != nil {
						out[idx] = sl.finishQC.Clone()
					}
				}
			}
			return out, nil
		}
		e.cond.Wait()
	}
}

// ValidateIndicator verifies Dumbo2 Predicate Q_r(W): at least n - f entries are non-nil,
// and every non-nil entry is a valid Boldyreva (f+1, n) threshold signature for (ep, members[idx]).
// Performs full threshold signature verification on every non-nil entry without caching or skipping.
func (e *Engine) ValidateIndicator(ep int, w []*bls.QC) bool {
	if len(w) != e.n {
		return false
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return false
	}
	e.mu.Lock()
	stale := e.minActiveEpoch > 0 && ep < e.minActiveEpoch
	e.mu.Unlock()
	if stale {
		return false
	}

	threshold := e.q.SQuorumSize() // f + 1
	validCount := 0
	for idx := 0; idx < e.n; idx++ {
		if w[idx] == nil {
			continue
		}
		signPayload := bls.FormatPRBCDoneMsg(ep, int64(e.members[idx]), nil)
		if !blsKS.ThreshVerifyQC(threshold, signPayload, w[idx]) {
			return false
		}
		validCount++
	}
	return validCount >= e.q.QuorumSize()
}

func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if oldEpoch+1 > e.minActiveEpoch {
		e.minActiveEpoch = oldEpoch + 1
	}
	for ep := range e.epochs {
		if ep <= oldEpoch {
			delete(e.epochs, ep)
		}
	}
	e.cond.Broadcast()
}
