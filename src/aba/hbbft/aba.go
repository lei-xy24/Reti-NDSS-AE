package hbbft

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

const MaxAllowedRound = 1024

type hbbftRound struct {
	sentVal      [2]bool
	valSenders   [2]map[int64]struct{}
	valuesMask   int // bit 0 -> value 0 in values_r, bit 1 -> value 1 in values_r
	auxSent      bool
	auxVotes     map[int64]int // sender -> 0 or 1
	confSent     bool
	confVotes    map[int64]int // sender -> bitmask 1, 2, or 3
	coinStarted  bool
	decidedSR    int
	roundAdvance bool
}

func newHBBFTRound() *hbbftRound {
	return &hbbftRound{
		valSenders: [2]map[int64]struct{}{{},{}},
		auxVotes:   make(map[int64]int),
		confVotes:  make(map[int64]int),
	}
}

type hbbftInstance struct {
	mu            sync.Mutex
	started       bool
	curRound      int
	finishSent    [2]bool
	finishSenders [2]map[int64]struct{}
	halted        bool
	decidedVal    int
	done          chan struct{}
	rounds        map[int]*hbbftRound
}

func newHBBFTInstance() *hbbftInstance {
	return &hbbftInstance{
		decidedVal:    -1,
		finishSenders: [2]map[int64]struct{}{{},{}},
		done:          make(chan struct{}),
		rounds:        make(map[int]*hbbftRound),
	}
}

func (inst *hbbftInstance) getRound(r int) *hbbftRound {
	rs, ok := inst.rounds[r]
	if !ok {
		rs = newHBBFTRound()
		inst.rounds[r] = rs
	}
	return rs
}

// Engine executes Dumbo Algorithm 7 (revised HBBFT unbiased ABA with CONF and FINISH strong-halting amendment).
type Engine struct {
	ctx       context.Context
	nodeID    int64
	n         int
	cfg       *config.Config
	q         quorum.Params
	crypto    *cryptolib.Crypto
	transport communication.Transport
	coin      *coin.Engine
	log       *logging.Logger

	mu                sync.RWMutex
	instances         map[int]*hbbftInstance
	minActiveInstance int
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
		cfg:       cfg,
		q:         q,
		crypto:    crypto,
		transport: transport,
		coin:      coinEngine,
		log:       log,
		instances: make(map[int]*hbbftInstance),
	}
}

func (e *Engine) getOrCreate(instanceID int) (*hbbftInstance, bool) {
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
		inst = newHBBFTInstance()
		e.instances[instanceID] = inst
	}
	return inst, true
}

func (e *Engine) maybeCorruptBit(b int) int {
	if e.cfg == nil || !e.cfg.IsMalicious(e.nodeID, e.q.FSize()) {
		return b
	}
	switch e.cfg.MaliciousMode {
	case 2:
		return 0
	case 3:
		return b ^ 1
	}
	return b
}

func (e *Engine) flush(out []message.ReplicaMessage) {
	for i := range out {
		raw, err := out[i].Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[HBBFT-ABA] serialize error: %v", err))
			continue
		}
		e.transport.Broadcast(message.ABA, raw)
	}
}

// ProposeAndWait starts ABA instanceID with inputBit (0 or 1) and blocks until strong halting (2f+1 FINISH) or ctx cancel.
func (e *Engine) ProposeAndWait(ctx context.Context, instanceID int, inputBit int) (int, error) {
	if inputBit != 0 && inputBit != 1 {
		return -1, fmt.Errorf("invalid ABA input bit %d", inputBit)
	}
	inst, ok := e.getOrCreate(instanceID)
	if !ok {
		return -1, fmt.Errorf("stale ABA instance %d", instanceID)
	}

	var out []message.ReplicaMessage
	var launchCoinRound int = -1

	inst.mu.Lock()
	if !inst.started && !inst.halted {
		inst.started = true
		inst.curRound = 0
		est := e.maybeCorruptBit(inputBit)
		rs := inst.getRound(0)
		if !rs.sentVal[est] {
			rs.sentVal[est] = true
			out = append(out, message.ReplicaMessage{
				Mtype:    message.ABA_BVAL,
				Instance: instanceID,
				Source:   e.nodeID,
				Round:    0,
				Value:    est,
			})
		}
		more, coinR := e.advanceRoundLocked(instanceID, inst, 0)
		out = append(out, more...)
		launchCoinRound = coinR
	}
	done := inst.done
	inst.mu.Unlock()

	e.flush(out)
	if launchCoinRound >= 0 {
		go e.resolveCoin(instanceID, inst, launchCoinRound)
	}

	select {
	case <-done:
		inst.mu.Lock()
		v := inst.decidedVal
		inst.mu.Unlock()
		return v, nil
	case <-ctx.Done():
		return -1, ctx.Err()
	case <-e.ctx.Done():
		return -1, e.ctx.Err()
	}
}

func (e *Engine) advanceRoundLocked(instanceID int, inst *hbbftInstance, r int) ([]message.ReplicaMessage, int) {
	if inst.halted || !inst.started || r != inst.curRound {
		return nil, -1
	}
	rs := inst.getRound(r)
	var out []message.ReplicaMessage

	// Alg. 7 lines 3-7: VAL amplification at f+1 and bin_values insertion at 2f+1.
	for b := 0; b <= 1; b++ {
		cnt := len(rs.valSenders[b])
		if cnt >= e.q.SQuorumSize() && !rs.sentVal[b] {
			rs.sentVal[b] = true
			out = append(out, message.ReplicaMessage{
				Mtype:    message.ABA_BVAL,
				Instance: instanceID,
				Source:   e.nodeID,
				Round:    r,
				Value:    b,
			})
		}
		if cnt >= e.q.QuorumSize() {
			rs.valuesMask |= (1 << uint(b))
		}
	}

	// Alg. 7 lines 8-9: wait until values_r != empty -> multicast AUX_r[w].
	if rs.valuesMask != 0 && !rs.auxSent {
		rs.auxSent = true
		w := 0
		if (rs.valuesMask & 1) == 0 {
			w = 1
		}
		out = append(out, message.ReplicaMessage{
			Mtype:    message.ABA_AUX,
			Instance: instanceID,
			Source:   e.nodeID,
			Round:    r,
			Value:    w,
		})
	}

	// Alg. 7 lines 10-11: wait until >= n-f AUX_r[x] with x in values_r -> multicast CONF_r[values_r].
	if rs.auxSent && !rs.confSent {
		validAux := 0
		for _, v := range rs.auxVotes {
			if (rs.valuesMask & (1 << uint(v))) != 0 {
				validAux++
			}
		}
		if validAux >= e.q.QuorumSize() {
			rs.confSent = true
			out = append(out, message.ReplicaMessage{
				Mtype:    message.ABA_CONF,
				Instance: instanceID,
				Source:   e.nodeID,
				Round:    r,
				Value:    rs.valuesMask,
			})
		}
	}

	// Alg. 7 lines 12-13: wait until >= n-f CONF_r[S] with S subseteq values_r -> trigger coin_r().
	if rs.confSent && !rs.coinStarted {
		validConf := 0
		unionMask := 0
		for _, sMask := range rs.confVotes {
			if sMask >= 1 && sMask <= 3 && (sMask & ^rs.valuesMask) == 0 {
				validConf++
				unionMask |= sMask
			}
		}
		if validConf >= e.q.QuorumSize() {
			rs.coinStarted = true
			rs.decidedSR = unionMask
			return out, r
		}
	}

	return out, -1
}

func (e *Engine) resolveCoin(instanceID int, inst *hbbftInstance, r int) {
	coinBit, err := e.coin.WaitCoinBit(e.ctx, instanceID, r)
	if err != nil || coinBit < 0 {
		return
	}

	var out []message.ReplicaMessage
	var nextCoinR int = -1

	inst.mu.Lock()
	if inst.halted || r != inst.curRound {
		inst.mu.Unlock()
		return
	}
	rs := inst.getRound(r)
	if rs.roundAdvance {
		inst.mu.Unlock()
		return
	}
	rs.roundAdvance = true

	var nextEst int
	if rs.decidedSR == 1 || rs.decidedSR == 2 {
		b := 0
		if rs.decidedSR == 2 {
			b = 1
		}
		// Amendment lines 25-26: if b == coin_r % 2, multicast FINISH(b).
		if b == coinBit && !inst.finishSent[b] {
			inst.finishSent[b] = true
			out = append(out, message.ReplicaMessage{
				Mtype:    message.ABA_FINISH,
				Instance: instanceID,
				Source:   e.nodeID,
				Value:    b,
			})
		}
		nextEst = b
	} else {
		nextEst = coinBit
	}

	// Advance to round r + 1.
	nextR := r + 1
	if nextR < MaxAllowedRound && !inst.halted {
		inst.curRound = nextR
		nextRS := inst.getRound(nextR)
		est := e.maybeCorruptBit(nextEst)
		if !nextRS.sentVal[est] {
			nextRS.sentVal[est] = true
			out = append(out, message.ReplicaMessage{
				Mtype:    message.ABA_BVAL,
				Instance: instanceID,
				Source:   e.nodeID,
				Round:    nextR,
				Value:    est,
			})
		}
		var more []message.ReplicaMessage
		more, nextCoinR = e.advanceRoundLocked(instanceID, inst, nextR)
		out = append(out, more...)
	}
	inst.mu.Unlock()

	e.flush(out)
	if nextCoinR >= 0 {
		go e.resolveCoin(instanceID, inst, nextCoinR)
	}
}

func (e *Engine) HandleABAMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeReplicaMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Source < 0 || int(msg.Source) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid HBBFT ABA MAC from node %d", msg.Source))
		return
	}
	if msg.Mtype != message.ABA_FINISH && (msg.Round < 0 || msg.Round >= MaxAllowedRound) {
		return
	}

	inst, ok := e.getOrCreate(msg.Instance)
	if !ok {
		return
	}

	var out []message.ReplicaMessage
	var coinR int = -1

	inst.mu.Lock()
	if inst.halted {
		inst.mu.Unlock()
		return
	}

	switch msg.Mtype {
	case message.ABA_BVAL:
		if msg.Value != 0 && msg.Value != 1 {
			inst.mu.Unlock()
			return
		}
		rs := inst.getRound(msg.Round)
		rs.valSenders[msg.Value][msg.Source] = struct{}{}
		out, coinR = e.advanceRoundLocked(msg.Instance, inst, msg.Round)

	case message.ABA_AUX:
		if msg.Value != 0 && msg.Value != 1 {
			inst.mu.Unlock()
			return
		}
		rs := inst.getRound(msg.Round)
		if _, exists := rs.auxVotes[msg.Source]; !exists {
			rs.auxVotes[msg.Source] = msg.Value
			out, coinR = e.advanceRoundLocked(msg.Instance, inst, msg.Round)
		}

	case message.ABA_CONF:
		if msg.Value < 1 || msg.Value > 3 {
			inst.mu.Unlock()
			return
		}
		rs := inst.getRound(msg.Round)
		if _, exists := rs.confVotes[msg.Source]; !exists {
			rs.confVotes[msg.Source] = msg.Value
			out, coinR = e.advanceRoundLocked(msg.Instance, inst, msg.Round)
		}

	case message.ABA_FINISH:
		if msg.Value != 0 && msg.Value != 1 {
			inst.mu.Unlock()
			return
		}
		b := msg.Value
		inst.finishSenders[b][msg.Source] = struct{}{}
		cnt := len(inst.finishSenders[b])
		// Amendment lines 27-29: amplify FINISH at f+1.
		if cnt >= e.q.SQuorumSize() && !inst.finishSent[b] {
			inst.finishSent[b] = true
			out = append(out, message.ReplicaMessage{
				Mtype:    message.ABA_FINISH,
				Instance: msg.Instance,
				Source:   e.nodeID,
				Value:    b,
			})
		}
		// Amendment lines 30-31: decide and halt at 2f+1.
		if cnt >= e.q.QuorumSize() && !inst.halted {
			inst.halted = true
			inst.decidedVal = b
			inst.rounds = nil
			close(inst.done)
		}
	}
	inst.mu.Unlock()

	e.flush(out)
	if coinR >= 0 {
		go e.resolveCoin(msg.Instance, inst, coinR)
	}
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
