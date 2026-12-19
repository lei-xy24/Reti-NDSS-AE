package pisa

import (
	"context"
	"fmt"
	"bftlib/src/aba/coin"
	"bftlib/src/communication"
	"bftlib/src/config"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
)

type ABAStatus int

const (
	STATUS_READY     ABAStatus = 0
	STATUS_AUX       ABAStatus = 1
	STATUS_DECIDED   ABAStatus = 2
	STATUS_TERMINATE ABAStatus = 3
)

type auxVote struct {
	val int
	maj int
}

type roundState struct {
	maj         int
	delta       int
	coinVal     int
	sentBvals   map[int]bool
	bvalSenders map[int]map[int64]struct{}
	seenMajs    map[int]bool
	binValues   map[int]bool
	auxSent     bool
	auxVotes    map[int64]auxVote
	coinStarted bool

	pendingAUX      []message.ReplicaMessage
	pendingAUXCount map[int64]int
	cachedBVAL      []message.ReplicaMessage
	cachedBVALSeen  map[int64]map[int]bool
	cachedAUX       []message.ReplicaMessage
	cachedAUXCount  map[int64]int
}

func newRoundState(r int) *roundState {
	initMaj := 2
	if r > 0 {
		initMaj = -1
	}
	return &roundState{
		maj:             initMaj,
		delta:           -1,
		coinVal:         -1,
		sentBvals:       make(map[int]bool, 2),
		bvalSenders:     map[int]map[int64]struct{}{0: {}, 1: {}},
		seenMajs:        make(map[int]bool, 3),
		binValues:       make(map[int]bool, 2),
		auxVotes:        make(map[int64]auxVote),
		pendingAUXCount: make(map[int64]int),
		cachedBVALSeen:  make(map[int64]map[int]bool),
		cachedAUXCount:  make(map[int64]int),
	}
}

type abaInstance struct {
	mu           sync.Mutex
	round        int
	status       ABAStatus
	decided      bool
	decidedRound int
	decidedVal   int
	done         chan struct{}
	rounds       map[int]*roundState
}

func newABAInstance() *abaInstance {
	return &abaInstance{
		round:        0,
		status:       STATUS_READY,
		decidedRound: -1,
		decidedVal:   -1,
		done:         make(chan struct{}),
		rounds:       make(map[int]*roundState),
	}
}

func (inst *abaInstance) getRound(r int) *roundState {
	rs, ok := inst.rounds[r]
	if !ok {
		rs = newRoundState(r)
		inst.rounds[r] = rs
	}
	return rs
}

type coinRoundTask struct {
	instanceID int
	inst       *abaInstance
	round      int
	votes      []auxVote
}

// Engine executes Pisa Reproposable Asynchronous Binary Agreement (RABA) instances for a single replica.
type Engine struct {
	ctx           context.Context
	nodeID        int64
	n             int
	cfg           *config.Config
	q             quorum.Params
	crypto        *cryptolib.Crypto
	transport     communication.Transport
	coin          *coin.Engine
	log           *logging.Logger
	verbose       bool
	biasRoundZero bool

	mu                sync.RWMutex
	instances         map[int]*abaInstance
	minActiveInstance int
	instanceStride    int
}

func NewEngine(
	ctx context.Context,
	nodeID int64,
	n int,
	cfg *config.Config,
	q quorum.Params,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	coinEngine *coin.Engine,
	log *logging.Logger,
	biasRoundZero bool,
) *Engine {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	verbose := false
	if cfg != nil {
		verbose = cfg.Verbose
	}
	return &Engine{
		ctx:            ctx,
		nodeID:         nodeID,
		n:              n,
		cfg:            cfg,
		q:              q,
		crypto:         crypto,
		transport:      transport,
		coin:           coinEngine,
		log:            log,
		verbose:        verbose,
		biasRoundZero:  biasRoundZero,
		instances:      make(map[int]*abaInstance),
		instanceStride: n,
	}
}

func (e *Engine) SetInstanceStride(stride int) {
	if stride <= 0 {
		return
	}
	e.mu.Lock()
	e.instanceStride = stride
	e.mu.Unlock()
}

func (e *Engine) SetBiasRoundZero(bias bool) {
	e.mu.Lock()
	e.biasRoundZero = bias
	e.mu.Unlock()
}

func (e *Engine) isBiasRoundZero() bool {
	e.mu.RLock()
	b := e.biasRoundZero
	e.mu.RUnlock()
	return b
}

func (e *Engine) getOrCreateInstance(instanceID int) (*abaInstance, bool) {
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
		inst = newABAInstance()
		e.instances[instanceID] = inst
	}
	return inst, true
}

func (e *Engine) getInstance(instanceID int) *abaInstance {
	e.mu.RLock()
	inst := e.instances[instanceID]
	e.mu.RUnlock()
	return inst
}

func (e *Engine) maybeCorruptVote(val int) int {
	if e.cfg == nil || !e.cfg.IsMalicious(e.nodeID, e.q.FSize()) {
		return val
	}
	switch e.cfg.MaliciousMode {
	case 2:
		return 0
	case 3:
		if val != 2 {
			return val ^ 1
		}
	}
	return val
}

func (e *Engine) flushOutbox(out []message.ReplicaMessage) {
	for i := range out {
		raw, err := out[i].Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ABA Error] failed to serialize message: %v", err))
			continue
		}
		e.transport.Broadcast(message.ABA, raw)
	}
}

// QueryStatus reports whether instanceID has reached a decision.
func (e *Engine) QueryStatus(instanceID int) bool {
	inst := e.getInstance(instanceID)
	if inst == nil {
		return false
	}
	inst.mu.Lock()
	decided := inst.decided
	inst.mu.Unlock()
	return decided
}

// QueryValue returns the decided bit (0 or 1), or -1 if not yet decided.
func (e *Engine) QueryValue(instanceID int) int {
	inst := e.getInstance(instanceID)
	if inst == nil {
		return -1
	}
	inst.mu.Lock()
	val := -1
	if inst.decided {
		val = inst.decidedVal
	}
	inst.mu.Unlock()
	return val
}

// WaitDecide blocks until instanceID decides a bit (0 or 1) or ctx is cancelled.
func (e *Engine) WaitDecide(ctx context.Context, instanceID int) (int, error) {
	inst, ok := e.getOrCreateInstance(instanceID)
	if !ok {
		return -1, fmt.Errorf("ABA instance %d belongs to a garbage-collected epoch", instanceID)
	}
	inst.mu.Lock()
	if inst.decided {
		v := inst.decidedVal
		inst.mu.Unlock()
		return v, nil
	}
	done := inst.done
	inst.mu.Unlock()

	select {
	case <-done:
		return e.QueryValue(instanceID), nil
	case <-ctx.Done():
		return -1, ctx.Err()
	}
}

// StartFromRoundZero proposes input (0 or 1) in round 0, or reproposes 1 when invoked again with input=1.
func (e *Engine) StartFromRoundZero(instanceID int, input int) {
	if input != 0 && input != 1 {
		return
	}
	inst, ok := e.getOrCreateInstance(instanceID)
	if !ok {
		return
	}

	var out []message.ReplicaMessage
	var coinTask *coinRoundTask

	inst.mu.Lock()
	if inst.status == STATUS_TERMINATE {
		inst.mu.Unlock()
		return
	}

	val := e.maybeCorruptVote(input)
	rs0 := inst.getRound(0)
	if !rs0.sentBvals[val] {
		rs0.sentBvals[val] = true
		rs0.maj = 2
		out = append(out, message.ReplicaMessage{
			Mtype:    message.ABA_BVAL,
			Instance: instanceID,
			Source:   e.nodeID,
			Value:    val,
			Maj:      2,
			Round:    0,
		})
	}

	if val == 1 && e.isBiasRoundZero() {
		newlyAdded := !rs0.binValues[1]
		rs0.binValues[1] = true
		if inst.round == 0 && !rs0.auxSent {
			rs0.auxSent = true
			inst.status = STATUS_AUX
			rs0.delta = 1
			auxVal := e.maybeCorruptVote(1)
			out = append(out, message.ReplicaMessage{
				Mtype:    message.ABA_AUX,
				Instance: instanceID,
				Source:   e.nodeID,
				Value:    auxVal,
				Maj:      1,
				Round:    0,
			})
		}
		if inst.round == 0 && newlyAdded {
			e.drainPendingAUXLocked(instanceID, inst, rs0, &out, &coinTask)
		}
	}
	inst.mu.Unlock()

	e.flushOutbox(out)
	if coinTask != nil {
		go e.finishRoundWithCoin(coinTask)
	}
}

func (e *Engine) sendBvalLocked(instanceID int, rs *roundState, r int, rawVal int, out *[]message.ReplicaMessage) {
	val := e.maybeCorruptVote(rawVal)
	if rs.sentBvals[val] {
		return
	}
	rs.sentBvals[val] = true
	mval := rs.maj
	if r == 0 && mval < 0 {
		mval = 2
	}
	*out = append(*out, message.ReplicaMessage{
		Mtype:    message.ABA_BVAL,
		Instance: instanceID,
		Source:   e.nodeID,
		Value:    val,
		Maj:      mval,
		Round:    r,
	})
}

func (e *Engine) drainPendingAUXLocked(
	instanceID int,
	inst *abaInstance,
	rs *roundState,
	out *[]message.ReplicaMessage,
	coinTask **coinRoundTask,
) {
	if len(rs.pendingAUX) == 0 {
		return
	}
	pending := rs.pendingAUX
	rs.pendingAUX = nil
	rs.pendingAUXCount = make(map[int64]int)
	for i := range pending {
		e.applyAUXLocked(instanceID, inst, pending[i], out, coinTask)
	}
}

func (e *Engine) applyBVALLocked(
	instanceID int,
	inst *abaInstance,
	m message.ReplicaMessage,
	out *[]message.ReplicaMessage,
	coinTask **coinRoundTask,
) {
	if inst.status == STATUS_TERMINATE || m.Round < inst.round {
		return
	}
	if m.Round > inst.round {
		frs := inst.getRound(m.Round)
		if frs.cachedBVALSeen[m.Source] == nil {
			frs.cachedBVALSeen[m.Source] = make(map[int]bool, 2)
		}
		if !frs.cachedBVALSeen[m.Source][m.Value] {
			frs.cachedBVALSeen[m.Source][m.Value] = true
			frs.cachedBVAL = append(frs.cachedBVAL, m)
		}
		return
	}

	r := inst.round
	rs := inst.getRound(r)
	if _, dup := rs.bvalSenders[m.Value][m.Source]; dup {
		return
	}
	rs.bvalSenders[m.Value][m.Source] = struct{}{}
	rs.seenMajs[m.Maj] = true

	cnt := len(rs.bvalSenders[m.Value])
	if cnt >= e.q.SQuorumSize() {
		e.sendBvalLocked(instanceID, rs, r, m.Value, out)
		if r == 0 && m.Value == 1 && e.isBiasRoundZero() {
			newlyAdded := !rs.binValues[1]
			rs.binValues[1] = true
			if !rs.auxSent {
				rs.auxSent = true
				inst.status = STATUS_AUX
				rs.delta = 1
				wireVal := e.maybeCorruptVote(1)
				*out = append(*out, message.ReplicaMessage{
					Mtype:    message.ABA_AUX,
					Instance: instanceID,
					Source:   e.nodeID,
					Value:    wireVal,
					Maj:      1,
					Round:    0,
				})
			}
			if newlyAdded {
				e.drainPendingAUXLocked(instanceID, inst, rs, out, coinTask)
			}
		}
	}

	if cnt >= e.q.QuorumSize() {
		newlyAdded := !rs.binValues[m.Value]
		rs.binValues[m.Value] = true

		if r == 0 {
			if rs.delta == -1 {
				rs.delta = m.Value
			}
		} else {
			prevCoin := inst.getRound(r - 1).coinVal
			if (m.Value == 1-prevCoin && !rs.seenMajs[prevCoin] && !rs.seenMajs[2]) ||
				(m.Value == prevCoin && !rs.seenMajs[1-prevCoin]) {
				if rs.delta == -1 {
					rs.delta = m.Value
				}
			}
		}

		if !rs.auxSent {
			rs.auxSent = true
			inst.status = STATUS_AUX
			proposedVal := 2
			if rs.delta == m.Value {
				proposedVal = m.Value
			}
			wireVal := e.maybeCorruptVote(proposedVal)
			*out = append(*out, message.ReplicaMessage{
				Mtype:    message.ABA_AUX,
				Instance: instanceID,
				Source:   e.nodeID,
				Value:    wireVal,
				Maj:      m.Value,
				Round:    r,
			})
		}

		if newlyAdded {
			e.drainPendingAUXLocked(instanceID, inst, rs, out, coinTask)
		}
	}
}

func (e *Engine) applyAUXLocked(
	instanceID int,
	inst *abaInstance,
	m message.ReplicaMessage,
	out *[]message.ReplicaMessage,
	coinTask **coinRoundTask,
) {
	if inst.status == STATUS_TERMINATE || m.Round < inst.round {
		return
	}
	if m.Round > inst.round {
		frs := inst.getRound(m.Round)
		if frs.cachedAUXCount[m.Source] < 2 {
			frs.cachedAUXCount[m.Source]++
			frs.cachedAUX = append(frs.cachedAUX, m)
		}
		return
	}

	r := inst.round
	rs := inst.getRound(r)

	// Strictly accept at most ONE AUX vote per distinct sender per round (fixes Audit §1.1).
	if _, alreadyVoted := rs.auxVotes[m.Source]; alreadyVoted {
		return
	}

	if r > 0 {
		if m.Maj == 2 || m.Value == 1-m.Maj {
			return
		}
		if m.Value != 2 && rs.delta != -1 && m.Value != rs.delta {
			return
		}
	}

	majReady := (m.Maj == 2) || rs.binValues[m.Maj]
	valReady := (m.Value == 2) || rs.binValues[m.Value]
	if !majReady || !valReady {
		if rs.pendingAUXCount[m.Source] < 2 {
			rs.pendingAUXCount[m.Source]++
			rs.pendingAUX = append(rs.pendingAUX, m)
		}
		return
	}

	rs.auxVotes[m.Source] = auxVote{val: m.Value, maj: m.Maj}

	if !rs.coinStarted && len(rs.auxVotes) >= e.q.QuorumSize() {
		rs.coinStarted = true
		snapshot := make([]auxVote, 0, len(rs.auxVotes))
		for _, v := range rs.auxVotes {
			snapshot = append(snapshot, v)
		}
		*coinTask = &coinRoundTask{
			instanceID: instanceID,
			inst:       inst,
			round:      r,
			votes:      snapshot,
		}
	}
}

func computePisaDecision(r int, c int, prevCoin int, votes []auxVote, qSize int) (estr int, majr int, decide bool, decideVal int) {
	var valCount [3]int
	var majCount [3]int
	for _, v := range votes {
		if v.val >= 0 && v.val <= 2 {
			valCount[v.val]++
		}
		if v.maj >= 0 && v.maj <= 2 {
			majCount[v.maj]++
		}
	}

	// Figure 2 lines 20-22 & Figure 3 lines 22-24: V_2(vals_r, b) >= Q
	if valCount[0] == 0 && valCount[1] >= qSize {
		estr, majr = 1, 1
		if c == 1 {
			return estr, majr, true, 1
		}
		return estr, majr, false, -1
	}
	if valCount[1] == 0 && valCount[0] >= qSize {
		estr, majr = 0, 0
		if c == 0 {
			return estr, majr, true, 0
		}
		return estr, majr, false, -1
	}

	// Figure 2 lines 23-29: r > 0 and (V_1(vals_r) = \bot or V_2(vals_r, b) < Q)
	// Equivalent to: r > 0 and not both 0 and 1 present in vals_r.
	if r > 0 && !(valCount[0] > 0 && valCount[1] > 0) {
		if majCount[0] == 0 && majCount[1] >= qSize {
			estr, majr = 1, 1
			if prevCoin == 1 && c == 1 {
				return estr, majr, true, 1
			}
			return estr, majr, false, -1
		}
		if majCount[1] == 0 && majCount[0] >= qSize {
			estr, majr = 0, 0
			if prevCoin == 0 && c == 0 {
				return estr, majr, true, 0
			}
			return estr, majr, false, -1
		}
		if majCount[0] > 0 && majCount[1] > 0 {
			return prevCoin, prevCoin, false, -1
		}
	}

	// Figure 2 lines 30-33 & Figure 3 lines 25-26: fallback to common coin
	estr = c
	if r == 0 {
		majr = c
	} else if valCount[0] > qSize/2 {
		majr = 0
	} else if valCount[1] > qSize/2 {
		majr = 1
	} else {
		majr = 2
	}
	return estr, majr, false, -1
}

func (e *Engine) finishRoundWithCoin(task *coinRoundTask) {
	instanceID := task.instanceID
	inst := task.inst
	r := task.round

	var c int
	if r == 0 && e.isBiasRoundZero() {
		c = 1
	} else {
		var err error
		c, err = e.coin.WaitCoinBit(e.ctx, instanceID, r)
		if err != nil {
			return
		}
	}

	var out []message.ReplicaMessage
	var nextCoinTask *coinRoundTask

	inst.mu.Lock()
	if inst.status == STATUS_TERMINATE || inst.round != r {
		inst.mu.Unlock()
		return
	}

	rs := inst.getRound(r)
	rs.coinVal = c
	prevCoin := -1
	if r > 0 {
		prevCoin = inst.getRound(r - 1).coinVal
	}

	estr, majr, shouldDecide, decideVal := computePisaDecision(r, c, prevCoin, task.votes, e.q.QuorumSize())
	if shouldDecide && !inst.decided {
		inst.decided = true
		inst.decidedRound = r
		inst.decidedVal = decideVal
		close(inst.done)
	}

	// Safe termination rule: once decided in round r*, any later round r > r* where
	// prevCoin == decidedVal && c == decidedVal guarantees every honest replica has decided in round r.
	if inst.decided && r > inst.decidedRound && prevCoin == inst.decidedVal && c == inst.decidedVal {
		inst.status = STATUS_TERMINATE
		delete(inst.rounds, r)
		inst.mu.Unlock()
		return
	}

	nextR := r + 1
	inst.round = nextR
	inst.status = STATUS_READY
	nextRS := inst.getRound(nextR)
	nextRS.maj = majr

	wireEst := e.maybeCorruptVote(estr)
	nextRS.sentBvals[wireEst] = true
	out = append(out, message.ReplicaMessage{
		Mtype:    message.ABA_BVAL,
		Instance: instanceID,
		Source:   e.nodeID,
		Value:    wireEst,
		Maj:      majr,
		Round:    nextR,
	})

	cachedBVAL := nextRS.cachedBVAL
	nextRS.cachedBVAL = nil
	nextRS.cachedBVALSeen = nil
	cachedAUX := nextRS.cachedAUX
	nextRS.cachedAUX = nil
	nextRS.cachedAUXCount = nil

	for i := range cachedBVAL {
		e.applyBVALLocked(instanceID, inst, cachedBVAL[i], &out, &nextCoinTask)
	}
	for i := range cachedAUX {
		e.applyAUXLocked(instanceID, inst, cachedAUX[i], &out, &nextCoinTask)
	}
	inst.mu.Unlock()

	e.flushOutbox(out)
	if nextCoinTask != nil {
		go e.finishRoundWithCoin(nextCoinTask)
	}
}

// HandleABAMsg authenticates and processes an inbound signed ABA message.
func (e *Engine) HandleABAMsg(signed []byte) {
	env, err := message.DeserializeMessageWithSignature(signed)
	if err != nil {
		return
	}
	m, err := message.DeserializeReplicaMessage(env.Msg)
	if err != nil {
		return
	}
	if m.Source < 0 || (e.n > 0 && int(m.Source) >= e.n) {
		return
	}
	if m.Round < 0 || m.Round > coin.MaxAllowedRound {
		return
	}
	switch m.Mtype {
	case message.ABA_BVAL:
		if (m.Value != 0 && m.Value != 1) || m.Maj < 0 || m.Maj > 2 {
			return
		}
	case message.ABA_AUX:
		if m.Value < 0 || m.Value > 2 || m.Maj < 0 || m.Maj > 2 {
			return
		}
	default:
		return
	}

	e.mu.RLock()
	minIns := e.minActiveInstance
	e.mu.RUnlock()
	if minIns > 0 && m.Instance < minIns {
		return
	}

	if !e.crypto.VerifyMAC(m.Source, env.Msg, env.Sig) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid ABA MAC from node %d", m.Source))
		return
	}

	inst, ok := e.getOrCreateInstance(m.Instance)
	if !ok {
		return
	}

	var out []message.ReplicaMessage
	var coinTask *coinRoundTask

	inst.mu.Lock()
	switch m.Mtype {
	case message.ABA_BVAL:
		e.applyBVALLocked(m.Instance, inst, m, &out, &coinTask)
	case message.ABA_AUX:
		e.applyAUXLocked(m.Instance, inst, m, &out, &coinTask)
	}
	inst.mu.Unlock()

	e.flushOutbox(out)
	if coinTask != nil {
		go e.finishRoundWithCoin(coinTask)
	}
}

// ClearEpoch prunes all ABA instances belonging to epochs <= oldEpoch.
func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 || e.n <= 0 {
		return
	}
	e.mu.Lock()
	stride := e.instanceStride
	if stride <= 0 {
		stride = e.n
	}
	nextMin := (oldEpoch + 1) * stride
	if nextMin > e.minActiveInstance {
		e.minActiveInstance = nextMin
	}
	for ins := range e.instances {
		if ins < e.minActiveInstance {
			delete(e.instances, ins)
		}
	}
	e.mu.Unlock()
}
