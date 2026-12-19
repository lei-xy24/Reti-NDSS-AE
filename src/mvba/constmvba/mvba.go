package constmvba

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/broadcast/wrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sync"
)

type mvbaEpochState struct {
	epochIDs      []int
	started       bool
	iterStarted   bool
	deliveredWRBC map[int]bool
	wrbcWaiters   map[int]chan struct{}

	curRound     int
	curK         int
	proposedZero map[int]bool
	reproposed   map[int]bool

	committedK    int
	committedHash []byte
	decided       bool
	decidedVec    []int
	done          chan struct{}

	rbcT1 int64
	rbcT2 int64
	rbcT3 int64
	abaT1 int64
}

func newMVBAEpochState(epochIDs []int) *mvbaEpochState {
	return &mvbaEpochState{
		epochIDs:      epochIDs,
		deliveredWRBC: make(map[int]bool),
		wrbcWaiters:   make(map[int]chan struct{}),
		curK:          -1,
		proposedZero:  make(map[int]bool),
		reproposed:    make(map[int]bool),
		committedK:    -1,
		done:          make(chan struct{}),
	}
}

const MinABAStride = 256

// Engine executes FIN's signature-free constant-round MVBA protocol (Paper Figure 3).
type Engine struct {
	ctx            context.Context
	nodeID         int64
	n              int
	abaStride      int
	members        []int
	q              quorum.Params
	crypto         *cryptolib.Crypto
	transport      communication.Transport
	wrbc           *wrbc.Engine
	coin           *coin.Engine
	aba            *pisa.Engine
	log            *logging.Logger
	verbose        bool
	sleepThreshold int64

	mu              sync.Mutex
	minActiveEpoch  int
	epochs          map[int]*mvbaEpochState
	distributeCache map[int]map[string][]int // wrbcInstanceID -> string(hash) -> verified vector
}

func NewEngine(
	ctx context.Context,
	nodeID int64,
	n int,
	members []int,
	q quorum.Params,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	wrbcEngine *wrbc.Engine,
	coinEngine *coin.Engine,
	abaEngine *pisa.Engine,
	log *logging.Logger,
	verbose bool,
	sleepTimerMs int,
) *Engine {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	if len(members) == 0 {
		members = make([]int, n)
		for i := 0; i < n; i++ {
			members[i] = i
		}
	}
	stride := n
	if stride < MinABAStride {
		stride = MinABAStride
	}
	if coinEngine != nil {
		coinEngine.SetInstanceStride(stride)
	}
	if abaEngine != nil {
		abaEngine.SetInstanceStride(stride)
	}
	eng := &Engine{
		ctx:             ctx,
		nodeID:          nodeID,
		n:               n,
		abaStride:       stride,
		members:         utils.CopyIntSlice(members),
		q:               q,
		crypto:          crypto,
		transport:       transport,
		wrbc:            wrbcEngine,
		coin:            coinEngine,
		aba:             abaEngine,
		log:             log,
		verbose:         verbose,
		sleepThreshold:  int64(sleepTimerMs),
		epochs:          make(map[int]*mvbaEpochState),
		distributeCache: make(map[int]map[string][]int),
	}
	wrbcEngine.SetDeliveryHandler(eng.onWRBCDeliver)
	return eng
}

func (e *Engine) defaultEpochIDs(ep int) []int {
	ids := make([]int, len(e.members))
	for i, m := range e.members {
		ids[i] = m + e.n*ep
	}
	return ids
}

func (e *Engine) getOrCreateEpochLocked(ep int) *mvbaEpochState {
	st, ok := e.epochs[ep]
	if !ok {
		st = newMVBAEpochState(e.defaultEpochIDs(ep))
		e.epochs[ep] = st
	}
	return st
}

// InitForEpoch initializes epoch metadata and advances WRBC's active epoch so early peer WRBCs can proceed.
func (e *Engine) InitForEpoch(ep int, instanceIDs []int, rbcT1 int64) {
	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st := e.getOrCreateEpochLocked(ep)
	if len(instanceIDs) > 0 {
		st.epochIDs = utils.CopyIntSlice(instanceIDs)
	}
	if rbcT1 > 0 && st.rbcT1 == 0 {
		st.rbcT1 = rbcT1
	}
	e.mu.Unlock()

	e.wrbc.SetEpoch(ep)
}

func (e *Engine) UpdateDelivered(ep int, deliveredVec []int) {
	e.wrbc.UpdateDelivered(ep, deliveredVec)
}

func (e *Engine) QueryStatus(ep int) bool {
	e.mu.Lock()
	st, ok := e.epochs[ep]
	decided := ok && st.decided
	e.mu.Unlock()
	return decided
}

func (e *Engine) QueryValue(ep int) []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.epochs[ep]
	if !ok || !st.decided {
		return nil
	}
	return utils.CopyIntSlice(st.decidedVec)
}

// WaitDecide blocks until MVBA decides an n-bit vector for epoch ep or ctx is cancelled.
func (e *Engine) WaitDecide(ctx context.Context, ep int) ([]int, error) {
	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, fmt.Errorf("MVBA epoch %d has been garbage-collected", ep)
	}
	st := e.getOrCreateEpochLocked(ep)
	if st.decided {
		v := utils.CopyIntSlice(st.decidedVec)
		e.mu.Unlock()
		return v, nil
	}
	done := st.done
	e.mu.Unlock()

	select {
	case <-done:
		return e.QueryValue(ep), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// StartMVBA initiates WRBC_instanceID with input and begins MVBA iterations as soon as n-f WRBCs deliver.
func (e *Engine) StartMVBA(instanceID int, ep int, input []int) {
	e.log.Print(e.verbose, logging.NormalLog, fmt.Sprintf("Starting ConstMVBA epoch %d, instance %d", ep, instanceID))
	now := utils.MakeTimestamp()

	e.wrbc.SetEpoch(ep)
	e.wrbc.Start(ep, instanceID, input)

	var startIter bool
	var st *mvbaEpochState
	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st = e.getOrCreateEpochLocked(ep)
	st.started = true
	st.rbcT3 = now
	for _, id := range st.epochIDs {
		if e.wrbc.QueryStatus(id) {
			st.deliveredWRBC[id] = true
		}
	}
	if !st.iterStarted && len(st.deliveredWRBC) >= e.q.QuorumSize() {
		st.iterStarted = true
		startIter = true
	}
	e.mu.Unlock()

	if startIter {
		go e.runIterations(ep, st)
	}
}

func (e *Engine) onWRBCDeliver(ep int, instanceID int, _ []byte) {
	var startIter bool
	var doReprop bool
	var repropABAID int
	var st *mvbaEpochState

	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st = e.getOrCreateEpochLocked(ep)
	st.deliveredWRBC[instanceID] = true
	if ch, ok := st.wrbcWaiters[instanceID]; ok {
		close(ch)
		delete(st.wrbcWaiters, instanceID)
	}

	if st.started && !st.iterStarted && len(st.deliveredWRBC) >= e.q.QuorumSize() {
		st.iterStarted = true
		startIter = true
	}
	if !st.decided && st.curK == instanceID && st.proposedZero[st.curRound] && !st.reproposed[st.curRound] {
		st.reproposed[st.curRound] = true
		repropABAID = st.curRound + e.abaStride*ep
		doReprop = true
	}
	e.mu.Unlock()

	if doReprop {
		e.aba.StartFromRoundZero(repropABAID, 1)
	}
	if startIter {
		go e.runIterations(ep, st)
	}
}

// electCandidate implements FIN Fig. 3 line 05: k <- Election(r), tossing a fresh common coin
// per iteration r = 0, 1, ... and sampling uniformly in [n] (with replacement).
func (e *Engine) electCandidate(ep int, iter int, epochIDs []int) (int, error) {
	coinBytes, err := e.coin.WaitCoinBytes(e.ctx, ep, coin.ElectionRoundForIter(iter))
	if err != nil {
		return -1, err
	}
	if len(coinBytes) < 8 || len(epochIDs) == 0 {
		return -1, fmt.Errorf("election coin for epoch %d iter %d too short (%d bytes)", ep, iter, len(coinBytes))
	}
	idx := int(binary.BigEndian.Uint64(coinBytes[0:8]) % uint64(len(epochIDs)))
	return epochIDs[idx], nil
}

func (e *Engine) runIterations(ep int, st *mvbaEpochState) {
	rbcT2 := utils.MakeTimestamp()
	e.mu.Lock()
	st.rbcT2 = rbcT2
	st.abaT1 = rbcT2
	epochIDs := utils.CopyIntSlice(st.epochIDs)
	e.mu.Unlock()

	for r := 0; r < e.abaStride; r++ {
		e.mu.Lock()
		stop := st.decided || (e.minActiveEpoch > 0 && ep < e.minActiveEpoch)
		e.mu.Unlock()
		if stop {
			return
		}

		k, err := e.electCandidate(ep, r, epochIDs)
		if err != nil {
			return
		}
		abaID := r + e.abaStride*ep

		e.mu.Lock()
		if st.decided || (e.minActiveEpoch > 0 && ep < e.minActiveEpoch) {
			e.mu.Unlock()
			return
		}
		st.curRound = r
		st.curK = k
		delivered := st.deliveredWRBC[k] || e.wrbc.QueryStatus(k)
		if delivered {
			st.deliveredWRBC[k] = true
		}
		e.mu.Unlock()

		if delivered {
			e.aba.StartFromRoundZero(abaID, 1)
		} else {
			e.aba.StartFromRoundZero(abaID, 0)

			var needImmediateReprop bool
			e.mu.Lock()
			st.proposedZero[r] = true
			if st.deliveredWRBC[k] || e.wrbc.QueryStatus(k) {
				st.deliveredWRBC[k] = true
				if !st.reproposed[r] {
					st.reproposed[r] = true
					needImmediateReprop = true
				}
			}
			e.mu.Unlock()

			if needImmediateReprop {
				e.aba.StartFromRoundZero(abaID, 1)
			}
		}

		val, err := e.aba.WaitDecide(e.ctx, abaID)
		if err != nil {
			return
		}
		if val == 1 {
			e.completeDecision(ep, st, k)
			return
		}
	}
}

func (e *Engine) waitForWRBCDelivery(ep int, st *mvbaEpochState, k int) ([]byte, bool) {
	if h := e.wrbc.QueryReq(k); len(h) > 0 {
		return h, true
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, false
	}
	if h := e.wrbc.QueryReq(k); len(h) > 0 {
		st.deliveredWRBC[k] = true
		e.mu.Unlock()
		return h, true
	}
	waitCh, ok := st.wrbcWaiters[k]
	if !ok {
		waitCh = make(chan struct{})
		st.wrbcWaiters[k] = waitCh
	}
	e.mu.Unlock()

	select {
	case <-waitCh:
		h := e.wrbc.QueryReq(k)
		return h, len(h) > 0
	case <-e.ctx.Done():
		return nil, false
	}
}

func (e *Engine) completeDecision(ep int, st *mvbaEpochState, k int) {
	// Paper Figure 3 line 13: wait for WRBC_k to wr-deliver committed hash h_k.
	h, ok := e.waitForWRBCDelivery(ep, st, k)
	if !ok {
		return
	}
	vec := e.wrbc.QueryVal(k)

	e.mu.Lock()
	if st.decided {
		e.mu.Unlock()
		return
	}
	st.committedK = k
	st.committedHash = utils.CopyBytes(h)

	if vec != nil {
		vecCopy := utils.CopyIntSlice(vec)
		st.decidedVec = vecCopy
		st.decided = true
		close(st.done)
		e.mu.Unlock()
		e.log.Print(e.verbose, logging.NormalLog, fmt.Sprintf("[ConstMVBA] Epoch %d decided candidate instance %d", ep, k))

		distMsg := message.WRBCMessage{
			Mtype:    message.MVBA_DISTRIBUTE,
			Source:   e.nodeID,
			Value:    vecCopy,
			Instance: k,
			Epoch:    ep,
		}
		raw, err := distMsg.Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[MVBA Error] failed to serialize distribute message: %v", err))
			return
		}
		e.transport.Broadcast(message.MVBA, raw)
		return
	}

	// Paper Figure 3 lines 16-19: T_i[k] == \bot; check if matching (VALUE, v_k) already arrived early.
	if byHash, exists := e.distributeCache[k]; exists {
		if cachedVec, exists2 := byHash[string(h)]; exists2 {
			st.decidedVec = utils.CopyIntSlice(cachedVec)
			st.decided = true
			close(st.done)
			e.mu.Unlock()
			e.log.Print(e.verbose, logging.NormalLog, fmt.Sprintf("[ConstMVBA] Epoch %d decided candidate instance %d", ep, k))
			return
		}
	}
	done := st.done
	e.mu.Unlock()

	select {
	case <-done:
	case <-e.ctx.Done():
	}
}

// HandleDistributeMsg processes (VALUE, T_j[k]) broadcasts (Paper Figure 3 lines 15, 17-19).
func (e *Engine) HandleDistributeMsg(signed []byte) {
	env, err := message.DeserializeMessageWithSignature(signed)
	if err != nil {
		return
	}
	content, err := message.DeserializeWRBCMessage(env.Msg)
	if err != nil {
		return
	}
	if content.Mtype != message.MVBA_DISTRIBUTE {
		return
	}
	if content.Source < 0 || (e.n > 0 && int(content.Source) >= e.n) {
		return
	}
	if !e.crypto.VerifyMAC(content.Source, env.Msg, env.Sig) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid MVBA_DISTRIBUTE MAC from node %d", content.Source))
		return
	}
	if !e.wrbc.ValidateProposalVector(content.Value) {
		return
	}

	curHash := wrbc.ComputeVectorHash(content.Instance, content.Value)

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.minActiveEpoch > 0 && content.Epoch < e.minActiveEpoch {
		return
	}
	st := e.getOrCreateEpochLocked(content.Epoch)
	if st.decided {
		return
	}

	if e.distributeCache[content.Instance] == nil {
		e.distributeCache[content.Instance] = make(map[string][]int)
	}
	vecCopy := utils.CopyIntSlice(content.Value)
	e.distributeCache[content.Instance][string(curHash)] = vecCopy

	if st.committedK == content.Instance && len(st.committedHash) > 0 && bytes.Equal(st.committedHash, curHash) {
		st.decidedVec = vecCopy
		st.decided = true
		close(st.done)
	}
}

// GetEpochTimings returns (rbc1StartMs, wrbcStartMs, rabaStartMs, ok) for FIN BreakdownLog calculation.
func (e *Engine) GetEpochTimings(ep int) (int64, int64, int64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.epochs[ep]
	if !ok || st.rbcT3 == 0 {
		return 0, 0, 0, false
	}
	return st.rbcT1, st.rbcT3, st.rbcT2, true
}

// ClearEpoch garbage-collects MVBA, WRBC, RABA, and common-coin state for epochs <= oldEpoch.
func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 || e.n <= 0 {
		return
	}
	e.mu.Lock()
	if oldEpoch+1 > e.minActiveEpoch {
		e.minActiveEpoch = oldEpoch + 1
	}
	for ep := range e.epochs {
		if ep <= oldEpoch {
			delete(e.epochs, ep)
		}
	}
	for ins := range e.distributeCache {
		if ins < e.minActiveEpoch*e.n {
			delete(e.distributeCache, ins)
		}
	}
	e.mu.Unlock()

	e.wrbc.ClearEpoch(oldEpoch)
	e.aba.ClearEpoch(oldEpoch)
	e.coin.ClearEpoch(oldEpoch)
}
