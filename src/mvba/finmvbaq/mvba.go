package finmvbaq

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/broadcast/avwbrbc"
	"bftlib/src/broadcast/wrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sync"
)

type epochState struct {
	epochIDs    []int
	started     bool
	iterStarted bool

	H             map[int][]byte                    // H_i[j]: wr-delivered or FINISH-quorum hash for avwBRBC_j
	V             map[int][]int                     // V_i[j]: r-delivered vector for avwBRBC_j
	F             map[int]bool                      // F_i[j]: >= n-f matching FINISH(j, h_j) received
	finishSenders map[int]map[string]map[int64]bool // instanceID -> string(hash) -> senderID -> true
	hWaiters      map[int]chan struct{}

	curRound     int
	curK         int
	proposedZero map[int]bool
	reproposed   map[int]bool

	committedK    int
	committedHash []byte
	decided       bool
	decidedVec    []int
	done          chan struct{}

	startMs     int64
	iterStartMs int64
}

func newEpochState(epochIDs []int) *epochState {
	return &epochState{
		epochIDs:      epochIDs,
		H:             make(map[int][]byte),
		V:             make(map[int][]int),
		F:             make(map[int]bool),
		finishSenders: make(map[int]map[string]map[int64]bool),
		hWaiters:      make(map[int]chan struct{}),
		curK:          -1,
		proposedZero:  make(map[int]bool),
		reproposed:    make(map[int]bool),
		committedK:    -1,
		done:          make(chan struct{}),
	}
}

const MinABAStride = 256

// Engine implements JUMBO Fig. 9 FIN-MVBA-Q: signature-free constant-round MVBA with optimal 1/2 quality.
type Engine struct {
	ctx       context.Context
	nodeID    int64
	n         int
	abaStride int
	members   []int
	q         quorum.Params
	crypto    *cryptolib.Crypto
	transport communication.Transport
	avw       *avwbrbc.Engine
	coin      *coin.Engine
	aba       *pisa.Engine
	log       *logging.Logger
	verbose   bool

	mu              sync.Mutex
	minActiveEpoch  int
	epochs          map[int]*epochState
	distributeCache map[int]map[string][]int
}

func NewEngine(
	ctx context.Context,
	nodeID int64,
	n int,
	members []int,
	q quorum.Params,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	avwEngine *avwbrbc.Engine,
	coinEngine *coin.Engine,
	abaEngine *pisa.Engine,
	log *logging.Logger,
	verbose bool,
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
		avw:             avwEngine,
		coin:            coinEngine,
		aba:             abaEngine,
		log:             log,
		verbose:         verbose,
		epochs:          make(map[int]*epochState),
		distributeCache: make(map[int]map[string][]int),
	}
	avwEngine.SetDeliverHandler(eng.onAVWDeliver)
	return eng
}

func (e *Engine) defaultEpochIDs(ep int) []int {
	ids := make([]int, len(e.members))
	for i, m := range e.members {
		ids[i] = m + e.n*ep
	}
	return ids
}

func (e *Engine) getOrCreateEpochLocked(ep int) *epochState {
	st, ok := e.epochs[ep]
	if !ok {
		st = newEpochState(e.defaultEpochIDs(ep))
		e.epochs[ep] = st
	}
	return st
}

func (e *Engine) recordHashLocked(ep int, st *epochState, instanceID int, h []byte, vec []int) (doReprop bool, repropABAID int) {
	if len(st.H[instanceID]) == 0 && len(h) > 0 {
		st.H[instanceID] = utils.CopyBytes(h)
	}
	if vec != nil && st.V[instanceID] == nil {
		st.V[instanceID] = utils.CopyIntSlice(vec)
	}
	if ch, ok := st.hWaiters[instanceID]; ok && len(st.H[instanceID]) > 0 {
		close(ch)
		delete(st.hWaiters, instanceID)
	}
	if !st.decided && st.curK == instanceID && len(st.H[instanceID]) > 0 &&
		st.proposedZero[st.curRound] && !st.reproposed[st.curRound] {
		st.reproposed[st.curRound] = true
		return true, st.curRound + e.abaStride*ep
	}
	return false, 0
}

// ProposeAndWait executes one full FIN-MVBA-Q epoch (with ordered_e and local proposal inputVec)
// and blocks until the agreed progress vector is decided.
func (e *Engine) ProposeAndWait(ctx context.Context, ep int, myInstanceID int, ordered []int, inputVec []int) ([]int, error) {
	now := utils.MakeTimestamp()
	e.avw.ConfigureEpoch(ep, ordered)
	e.avw.Start(ep, myInstanceID, inputVec)

	var startIter bool
	var st *epochState
	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, fmt.Errorf("FIN-MVBA-Q epoch %d already pruned", ep)
	}
	st = e.getOrCreateEpochLocked(ep)
	st.started = true
	if st.startMs == 0 {
		st.startMs = now
	}
	if !st.iterStarted && len(st.F) >= e.q.QuorumSize() {
		st.iterStarted = true
		startIter = true
	}
	done := st.done
	e.mu.Unlock()

	if startIter {
		e.avw.AbandonEpoch(ep)
		go e.runIterations(ep, st)
	}

	select {
	case <-done:
		e.mu.Lock()
		res := utils.CopyIntSlice(st.decidedVec)
		e.mu.Unlock()
		return res, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *Engine) onAVWDeliver(ep int, instanceID int, committedHash []byte, localVec []int) {
	var doReprop bool
	var repropABAID int

	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st := e.getOrCreateEpochLocked(ep)
	doReprop, repropABAID = e.recordHashLocked(ep, st, instanceID, committedHash, localVec)
	e.mu.Unlock()

	// Fig. 9 line 4: multicast FINISH(j, h_j)
	finMsg := message.WRBCMessage{
		Mtype:    message.MVBA_FINISH,
		Instance: instanceID,
		Source:   e.nodeID,
		Hash:     utils.CopyBytes(committedHash),
		Epoch:    ep,
	}
	if raw, err := finMsg.Serialize(); err == nil {
		e.transport.Broadcast(message.MVBA, raw)
	}

	if doReprop {
		e.aba.StartFromRoundZero(repropABAID, 1)
	}
}

func (e *Engine) HandleMsg(signed []byte) {
	env, err := message.DeserializeMessageWithSignature(signed)
	if err != nil {
		return
	}
	m, err := message.DeserializeWRBCMessage(env.Msg)
	if err != nil {
		return
	}
	if m.Source < 0 || int(m.Source) >= e.n || m.Epoch <= 0 {
		return
	}
	if !e.crypto.VerifyMAC(m.Source, env.Msg, env.Sig) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid FIN-MVBA-Q MAC from node %d", m.Source))
		return
	}

	switch m.Mtype {
	case message.MVBA_FINISH:
		e.handleFinish(m)
	case message.MVBA_DISTRIBUTE:
		e.handleDistribute(m)
	}
}

func (e *Engine) handleFinish(m message.WRBCMessage) {
	if len(m.Hash) != 32 {
		return
	}
	ownerIdx := m.Instance - e.n*m.Epoch
	if ownerIdx < 0 || ownerIdx >= e.n {
		return
	}
	hKey := string(m.Hash)

	var startIter bool
	var doReprop bool
	var repropABAID int
	var st *epochState

	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st = e.getOrCreateEpochLocked(m.Epoch)
	if st.finishSenders[m.Instance] == nil {
		st.finishSenders[m.Instance] = make(map[string]map[int64]bool)
	}
	if st.finishSenders[m.Instance][hKey] == nil {
		st.finishSenders[m.Instance][hKey] = make(map[int64]bool)
	}
	st.finishSenders[m.Instance][hKey][m.Source] = true

	// Fig. 9 lines 7-10: upon receiving n - f same FINISH(j, h_j) from distinct nodes
	if len(st.finishSenders[m.Instance][hKey]) >= e.q.QuorumSize() && !st.F[m.Instance] {
		st.F[m.Instance] = true
		doReprop, repropABAID = e.recordHashLocked(m.Epoch, st, m.Instance, m.Hash, nil)
		if st.started && !st.iterStarted && len(st.F) >= e.q.QuorumSize() {
			st.iterStarted = true
			startIter = true
		}
	}
	e.mu.Unlock()

	if doReprop {
		e.aba.StartFromRoundZero(repropABAID, 1)
	}
	if startIter {
		e.avw.AbandonEpoch(m.Epoch)
		go e.runIterations(m.Epoch, st)
	}
}

// electCandidate implements JUMBO Fig. 9 line 12: k <- Election(r), tossing a fresh common coin
// per iteration r = 0, 1, ... and sampling uniformly in [n] (with replacement).
func (e *Engine) electCandidate(ep int, iter int, epochIDs []int) (int, error) {
	coinBytes, err := e.coin.WaitCoinBytes(e.ctx, ep, coin.ElectionRoundForIter(iter))
	if err != nil {
		return -1, err
	}
	if len(coinBytes) < 8 || len(epochIDs) == 0 {
		return -1, fmt.Errorf("election coin too short for epoch %d iter %d", ep, iter)
	}
	idx := int(binary.BigEndian.Uint64(coinBytes[0:8]) % uint64(len(epochIDs)))
	return epochIDs[idx], nil
}

func (e *Engine) runIterations(ep int, st *epochState) {
	now := utils.MakeTimestamp()
	e.mu.Lock()
	if st.iterStartMs == 0 {
		st.iterStartMs = now
	}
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
		hasH := len(st.H[k]) > 0
		if !hasH {
			if h := e.avw.QueryReq(k); len(h) > 0 {
				st.H[k] = h
				hasH = true
			}
		}
		e.mu.Unlock()

		if hasH {
			e.aba.StartFromRoundZero(abaID, 1)
		} else {
			e.aba.StartFromRoundZero(abaID, 0)

			var immediateReprop bool
			e.mu.Lock()
			st.proposedZero[r] = true
			if len(st.H[k]) == 0 {
				if h := e.avw.QueryReq(k); len(h) > 0 {
					st.H[k] = h
				}
			}
			if len(st.H[k]) > 0 && !st.reproposed[r] {
				st.reproposed[r] = true
				immediateReprop = true
			}
			e.mu.Unlock()

			if immediateReprop {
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

func (e *Engine) waitForHash(ep int, st *epochState, k int) ([]byte, bool) {
	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, false
	}
	if len(st.H[k]) > 0 {
		cp := utils.CopyBytes(st.H[k])
		e.mu.Unlock()
		return cp, true
	}
	if h := e.avw.QueryReq(k); len(h) > 0 {
		st.H[k] = utils.CopyBytes(h)
		e.mu.Unlock()
		return h, true
	}
	waitCh, ok := st.hWaiters[k]
	if !ok {
		waitCh = make(chan struct{})
		st.hWaiters[k] = waitCh
	}
	e.mu.Unlock()

	select {
	case <-waitCh:
		e.mu.Lock()
		cp := utils.CopyBytes(st.H[k])
		e.mu.Unlock()
		return cp, len(cp) > 0
	case <-e.ctx.Done():
		return nil, false
	}
}

func (e *Engine) completeDecision(ep int, st *epochState, k int) {
	// Fig. 9 line 20: wait until H_i[k] != \bot
	h, ok := e.waitForHash(ep, st, k)
	if !ok {
		return
	}

	localVec := e.avw.QueryVal(k)

	e.mu.Lock()
	if st.decided {
		e.mu.Unlock()
		return
	}
	st.committedK = k
	st.committedHash = utils.CopyBytes(h)

	var vec []int
	if len(st.V[k]) == e.n && bytes.Equal(wrbc.ComputeVectorHash(k, st.V[k]), h) {
		vec = utils.CopyIntSlice(st.V[k])
	} else if len(localVec) == e.n && bytes.Equal(wrbc.ComputeVectorHash(k, localVec), h) {
		vec = utils.CopyIntSlice(localVec)
		st.V[k] = vec
	}

	if vec != nil {
		st.decidedVec = vec
		st.decided = true
		close(st.done)
		e.mu.Unlock()

		// Fig. 9 line 22: multicast Value(V_i[k])
		distMsg := message.WRBCMessage{
			Mtype:    message.MVBA_DISTRIBUTE,
			Instance: k,
			Source:   e.nodeID,
			Value:    vec,
			Epoch:    ep,
		}
		if raw, err := distMsg.Serialize(); err == nil {
			e.transport.Broadcast(message.MVBA, raw)
		}
		return
	}

	if byHash, exists := e.distributeCache[k]; exists {
		if cachedVec, exists2 := byHash[string(h)]; exists2 {
			st.decidedVec = utils.CopyIntSlice(cachedVec)
			st.decided = true
			close(st.done)
			e.mu.Unlock()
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

func (e *Engine) handleDistribute(m message.WRBCMessage) {
	if len(m.Value) != e.n {
		return
	}
	ownerIdx := m.Instance - e.n*m.Epoch
	if ownerIdx < 0 || ownerIdx >= e.n {
		return
	}
	curHash := wrbc.ComputeVectorHash(m.Instance, m.Value)

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		return
	}
	st := e.getOrCreateEpochLocked(m.Epoch)
	if st.decided {
		return
	}
	if e.distributeCache[m.Instance] == nil {
		e.distributeCache[m.Instance] = make(map[string][]int)
	}
	vecCopy := utils.CopyIntSlice(m.Value)
	e.distributeCache[m.Instance][string(curHash)] = vecCopy

	if st.committedK == m.Instance && len(st.committedHash) > 0 && bytes.Equal(st.committedHash, curHash) {
		st.decidedVec = vecCopy
		st.decided = true
		close(st.done)
	}
}

// GetEpochTimings returns (avwMs, iterStartMs, ok) for FIN-NG BreakdownLog calculation.
func (e *Engine) GetEpochTimings(ep int) (int64, int64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.epochs[ep]
	if !ok || st.startMs == 0 {
		return 0, 0, false
	}
	avwMs := st.iterStartMs - st.startMs
	if avwMs < 0 {
		avwMs = 0
	}
	return avwMs, st.iterStartMs, true
}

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

	e.avw.ClearEpoch(oldEpoch)
	e.aba.ClearEpoch(oldEpoch)
	e.coin.ClearEpoch(oldEpoch)
}
