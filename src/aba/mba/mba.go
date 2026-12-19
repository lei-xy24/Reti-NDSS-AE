package mba

import (
	"context"
	"fmt"
	"bftlib/src/aba/pisa"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
)

func makeValKey(isBot bool, val []byte) string {
	if isBot {
		return ""
	}
	return "V:" + string(val)
}

type mbaInstance struct {
	mu       sync.Mutex
	proposed bool

	bvPerSourceCount map[int64]int
	bvSenders        map[string]map[int64]struct{}
	bvSent           map[string]bool
	binValues        map[string]bool
	valByKey         map[string][]byte

	aux1Sent   bool
	aux1Raw    map[int64]string
	validAux1  map[int64]string
	aux1Counts map[string]int

	aux2Sent   bool
	aux2Raw    map[int64]string
	validAux2  map[int64]string
	aux2Counts map[string]int

	abaStarted bool
	abaBit     int
	winnerCh   chan struct{}
	winnerSet  bool
	winnerVal  []byte

	memoDecided bool
	memoIsBot   bool
	memoVal     []byte
}

func newMBAInstance() *mbaInstance {
	return &mbaInstance{
		bvPerSourceCount: make(map[int64]int),
		bvSenders:        make(map[string]map[int64]struct{}),
		bvSent:           make(map[string]bool),
		binValues:        make(map[string]bool),
		valByKey:         make(map[string][]byte),
		aux1Raw:          make(map[int64]string),
		validAux1:        make(map[int64]string),
		aux1Counts:       make(map[string]int),
		aux2Raw:          make(map[int64]string),
		validAux2:        make(map[int64]string),
		aux2Counts:       make(map[string]int),
		abaBit:           -1,
		winnerCh:         make(chan struct{}),
	}
}

type mbaActions struct {
	broadcasts []message.MBAMessage
	startABA   bool
	abaBit     int
}

// Engine implements signature-free asynchronous Multivalued Byzantine Agreement (MR17)
// with O(n^2) messages and O(1) expected time by reducing to Pillar ABA.
type Engine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	proto     message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	aba       *pisa.Engine
	log       *logging.Logger

	mu                sync.Mutex
	minActiveInstance int
	instances         map[int]*mbaInstance
}

func NewEngine(
	nodeID int64,
	n int,
	proto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	pillarABA *pisa.Engine,
	log *logging.Logger,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	return &Engine{
		nodeID:    nodeID,
		n:         n,
		q:         quorum.NewParams(n),
		proto:     proto,
		crypto:    crypto,
		transport: transport,
		aba:       pillarABA,
		log:       log,
		instances: make(map[int]*mbaInstance),
	}
}

func (e *Engine) getOrCreate(instanceID int) (*mbaInstance, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.minActiveInstance > 0 && instanceID < e.minActiveInstance {
		return nil, false
	}
	inst, ok := e.instances[instanceID]
	if !ok {
		inst = newMBAInstance()
		e.instances[instanceID] = inst
	}
	return inst, true
}

func (e *Engine) abaInstanceID(instanceID int) int {
	return instanceID * e.n
}

func (e *Engine) isAux2KeyAdmissibleLocked(inst *mbaInstance, key string) bool {
	if key != "" {
		return inst.binValues[key]
	}
	// AUX2(⊥) is admissible iff either ⊥ ∈ binValues or >= 2 distinct values entered binValues.
	return inst.binValues[""] || len(inst.binValues) >= 2
}

func (e *Engine) refreshAuxLocked(instanceID int, inst *mbaInstance, act *mbaActions) {
	qSize := e.q.QuorumSize()
	sqSize := e.q.SQuorumSize()

	for src, key := range inst.aux1Raw {
		if _, already := inst.validAux1[src]; already {
			continue
		}
		if inst.binValues[key] {
			inst.validAux1[src] = key
			inst.aux1Counts[key]++
		}
	}

	if !inst.aux2Sent && len(inst.validAux1) >= qSize {
		inst.aux2Sent = true
		chosenKey := ""
		for key, cnt := range inst.aux1Counts {
			if key != "" && cnt >= qSize {
				chosenKey = key
				break
			}
		}
		if chosenKey != "" {
			vCopy := make([]byte, len(inst.valByKey[chosenKey]))
			copy(vCopy, inst.valByKey[chosenKey])
			act.broadcasts = append(act.broadcasts, message.MBAMessage{
				Mtype:    message.MBA_AUX2,
				Instance: instanceID,
				Source:   e.nodeID,
				IsBot:    false,
				Value:    vCopy,
			})
		} else {
			act.broadcasts = append(act.broadcasts, message.MBAMessage{
				Mtype:    message.MBA_AUX2,
				Instance: instanceID,
				Source:   e.nodeID,
				IsBot:    true,
			})
		}
	}

	for src, key := range inst.aux2Raw {
		if _, already := inst.validAux2[src]; already {
			continue
		}
		if e.isAux2KeyAdmissibleLocked(inst, key) {
			inst.validAux2[src] = key
			inst.aux2Counts[key]++
			if key != "" && !inst.winnerSet && inst.aux2Counts[key] >= sqSize {
				vCopy := make([]byte, len(inst.valByKey[key]))
				copy(vCopy, inst.valByKey[key])
				inst.winnerVal = vCopy
				inst.winnerSet = true
				close(inst.winnerCh)
			}
		}
	}

	if !inst.abaStarted && len(inst.validAux2) >= qSize {
		inst.abaStarted = true
		bit := 0
		for key, cnt := range inst.aux2Counts {
			if key != "" && cnt >= qSize {
				bit = 1
				break
			}
		}
		inst.abaBit = bit
		act.startABA = true
		act.abaBit = bit
	}
}

func (e *Engine) applyBVLocked(instanceID int, inst *mbaInstance, src int64, isBot bool, val []byte, act *mbaActions) {
	key := makeValKey(isBot, val)
	senders := inst.bvSenders[key]
	if senders == nil {
		if inst.bvPerSourceCount[src] >= e.n+2 {
			return
		}
		senders = make(map[int64]struct{})
		inst.bvSenders[key] = senders
	}
	if _, dup := senders[src]; dup {
		return
	}
	if inst.bvPerSourceCount[src] >= e.n+2 {
		return
	}
	inst.bvPerSourceCount[src]++
	senders[src] = struct{}{}
	if !isBot {
		if _, exists := inst.valByKey[key]; !exists {
			vCopy := make([]byte, len(val))
			copy(vCopy, val)
			inst.valByKey[key] = vCopy
		}
	}

	cnt := len(senders)
	if cnt >= e.q.SQuorumSize() && !inst.bvSent[key] && len(inst.bvSent) <= e.n+2 {
		inst.bvSent[key] = true
		var vCopy []byte
		if !isBot {
			vCopy = make([]byte, len(inst.valByKey[key]))
			copy(vCopy, inst.valByKey[key])
		}
		act.broadcasts = append(act.broadcasts, message.MBAMessage{
			Mtype:    message.MBA_BV,
			Instance: instanceID,
			Source:   e.nodeID,
			IsBot:    isBot,
			Value:    vCopy,
		})
	}

	if cnt >= e.q.QuorumSize() && !inst.binValues[key] {
		inst.binValues[key] = true
		if !inst.aux1Sent {
			inst.aux1Sent = true
			var vCopy []byte
			if !isBot {
				vCopy = make([]byte, len(inst.valByKey[key]))
				copy(vCopy, inst.valByKey[key])
			}
			act.broadcasts = append(act.broadcasts, message.MBAMessage{
				Mtype:    message.MBA_AUX1,
				Instance: instanceID,
				Source:   e.nodeID,
				IsBot:    isBot,
				Value:    vCopy,
			})
		}
		e.refreshAuxLocked(instanceID, inst, act)
	}
}

func (e *Engine) execActions(instanceID int, act mbaActions) {
	for i := range act.broadcasts {
		raw, err := act.broadcasts[i].Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[MBA Error] serialize failed: %v", err))
			continue
		}
		e.transport.Broadcast(e.proto, raw)
	}
	if act.startABA {
		e.aba.StartFromRoundZero(e.abaInstanceID(instanceID), act.abaBit)
	}
}

func (e *Engine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeMBAMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Instance <= 0 || msg.Source < 0 || int(msg.Source) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid MBA MAC from node %d", msg.Source))
		return
	}
	if !msg.IsBot && len(msg.Value) == 0 {
		return
	}

	inst, active := e.getOrCreate(msg.Instance)
	if !active {
		return
	}

	var act mbaActions
	inst.mu.Lock()
	switch msg.Mtype {
	case message.MBA_BV:
		e.applyBVLocked(msg.Instance, inst, msg.Source, msg.IsBot, msg.Value, &act)

	case message.MBA_AUX1:
		if _, dup := inst.aux1Raw[msg.Source]; !dup {
			key := makeValKey(msg.IsBot, msg.Value)
			if !msg.IsBot {
				if _, exists := inst.valByKey[key]; !exists {
					vCopy := make([]byte, len(msg.Value))
					copy(vCopy, msg.Value)
					inst.valByKey[key] = vCopy
				}
			}
			inst.aux1Raw[msg.Source] = key
			e.refreshAuxLocked(msg.Instance, inst, &act)
		}

	case message.MBA_AUX2:
		if _, dup := inst.aux2Raw[msg.Source]; !dup {
			key := makeValKey(msg.IsBot, msg.Value)
			if !msg.IsBot {
				if _, exists := inst.valByKey[key]; !exists {
					vCopy := make([]byte, len(msg.Value))
					copy(vCopy, msg.Value)
					inst.valByKey[key] = vCopy
				}
			}
			inst.aux2Raw[msg.Source] = key
			e.refreshAuxLocked(msg.Instance, inst, &act)
		}
	}
	inst.mu.Unlock()

	e.execActions(msg.Instance, act)
}

// ProposeAndWait executes mba-propose(val or ⊥) for instanceID and blocks until mba-decide outputs (v, false, nil) or (nil, true, nil).
func (e *Engine) ProposeAndWait(ctx context.Context, instanceID int, val []byte, isBot bool) ([]byte, bool, error) {
	if instanceID <= 0 {
		return nil, true, fmt.Errorf("invalid MBA instance %d", instanceID)
	}
	if !isBot && len(val) == 0 {
		isBot = true
	}
	inst, active := e.getOrCreate(instanceID)
	if !active {
		return nil, true, fmt.Errorf("MBA instance %d already pruned", instanceID)
	}

	var act mbaActions
	inst.mu.Lock()
	if inst.memoDecided {
		if inst.memoIsBot {
			inst.mu.Unlock()
			return nil, true, nil
		}
		cp := make([]byte, len(inst.memoVal))
		copy(cp, inst.memoVal)
		inst.mu.Unlock()
		return cp, false, nil
	}
	if !inst.proposed {
		inst.proposed = true
		key := makeValKey(isBot, val)
		inst.bvSent[key] = true
		var vCopy []byte
		if !isBot {
			vCopy = make([]byte, len(val))
			copy(vCopy, val)
			inst.valByKey[key] = vCopy
		}
		act.broadcasts = append(act.broadcasts, message.MBAMessage{
			Mtype:    message.MBA_BV,
			Instance: instanceID,
			Source:   e.nodeID,
			IsBot:    isBot,
			Value:    vCopy,
		})
		e.applyBVLocked(instanceID, inst, e.nodeID, isBot, val, &act)
	}
	winnerCh := inst.winnerCh
	inst.mu.Unlock()

	e.execActions(instanceID, act)

	b, err := e.aba.WaitDecide(ctx, e.abaInstanceID(instanceID))
	if err != nil {
		return nil, true, err
	}
	if b == 0 {
		inst.mu.Lock()
		inst.memoDecided = true
		inst.memoIsBot = true
		inst.mu.Unlock()
		return nil, true, nil
	}

	select {
	case <-winnerCh:
	case <-ctx.Done():
		return nil, true, ctx.Err()
	}

	inst.mu.Lock()
	out := make([]byte, len(inst.winnerVal))
	copy(out, inst.winnerVal)
	inst.memoDecided = true
	inst.memoIsBot = false
	inst.memoVal = out
	cp := make([]byte, len(out))
	copy(cp, out)
	inst.mu.Unlock()
	return cp, false, nil
}

func (e *Engine) ClearInstancesBefore(minInstanceID int) {
	if minInstanceID <= 0 {
		return
	}
	e.mu.Lock()
	if minInstanceID > e.minActiveInstance {
		e.minActiveInstance = minInstanceID
	}
	for id := range e.instances {
		if id < e.minActiveInstance {
			delete(e.instances, id)
		}
	}
	e.mu.Unlock()
}
