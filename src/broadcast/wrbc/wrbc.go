package wrbc

import (
	"bytes"
	"fmt"
	"bftlib/src/broadcast"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sort"
	"sync"
)

const (
	wrbcFutureActiveWindow       = 32
	wrbcMaxFutureBufferedPerPeer = 2048
	wrbcUncertifiedCapPerPeer    = 64
)

type wrbcFutureKey struct {
	epoch    int
	instance int
	mtype    message.TypeOfMessage
}

// ComputeVectorHash computes the domain-separated WRBC commitment Hash(instanceID || Serialize(vec)).
func ComputeVectorHash(instanceID int, vec []int) []byte {
	tmpmsg := message.WRBCMessage{
		Value: vec,
	}
	tmp, _ := tmpmsg.Serialize()
	return cryptolib.GenInstanceHash(utils.IntToBytes(instanceID), tmp)
}

type wrbcInstance struct {
	echoSent       bool
	readySent      bool
	delivered      bool
	committedHash  []byte
	receivedVec    []int
	usedQuorumKeys []string
}

func (inst *wrbcInstance) recordQuorumKey(key string) {
	for _, k := range inst.usedQuorumKeys {
		if k == key {
			return
		}
	}
	inst.usedQuorumKeys = append(inst.usedQuorumKeys, key)
}

// Engine implements FIN's Weak Reliable Broadcast (Paper Figure 3 lines 21-37)
// with external ACS validity predicate Q(W_j, W) (Paper Figure 5).
type Engine struct {
	nodeID    int64
	n         int
	quorum    *quorum.Quorum
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger
	verbose   bool

	mu             sync.Mutex
	curEpoch       int
	minActiveEpoch int
	peerMaxEpoch   []int
	futureByPeer   []map[wrbcFutureKey]message.WRBCMessage
	futureOrder    [][]wrbcFutureKey
	instances      map[int]*wrbcInstance
	deliveredRBC   map[int][]bool                      // epoch -> local delivered ECRBC vector W
	pendingSends   map[int]map[int]message.WRBCMessage // epoch -> instanceID -> buffered SEND awaiting Q(W_j, W)
	onDeliver      broadcast.DeliveryHandler
}

func NewEngine(
	nodeID int64,
	n int,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
	verbose bool,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	var peerMax []int
	var futMap []map[wrbcFutureKey]message.WRBCMessage
	var futOrd [][]wrbcFutureKey
	if n > 0 {
		peerMax = make([]int, n)
		futMap = make([]map[wrbcFutureKey]message.WRBCMessage, n)
		futOrd = make([][]wrbcFutureKey, n)
		for i := 0; i < n; i++ {
			futMap[i] = make(map[wrbcFutureKey]message.WRBCMessage)
		}
	}
	return &Engine{
		nodeID:       nodeID,
		n:            n,
		quorum:       quorum.NewQuorum(n),
		crypto:       crypto,
		transport:    transport,
		log:          log,
		verbose:      verbose,
		peerMaxEpoch: peerMax,
		futureByPeer: futMap,
		futureOrder:  futOrd,
		instances:    make(map[int]*wrbcInstance),
		deliveredRBC: make(map[int][]bool),
		pendingSends: make(map[int]map[int]message.WRBCMessage),
	}
}

func (e *Engine) SetDeliveryHandler(fn broadcast.DeliveryHandler) {
	e.mu.Lock()
	e.onDeliver = fn
	e.mu.Unlock()
}

func (e *Engine) getOrCreateLocked(instanceID int) *wrbcInstance {
	inst, ok := e.instances[instanceID]
	if !ok {
		inst = &wrbcInstance{}
		e.instances[instanceID] = inst
	}
	return inst
}

func wrbcQuorumKey(instanceID int, hash []byte) string {
	return fmt.Sprintf("%d:%x", instanceID, hash)
}

// ValidateProposalVector checks the static part of Q(W_j, W):
// |W_j| == n, every entry in {0, 1}, and at least n - f entries equal 1.
func (e *Engine) ValidateProposalVector(vec []int) bool {
	if len(vec) != e.n {
		return false
	}
	ones := 0
	for i := 0; i < e.n; i++ {
		if vec[i] == 1 {
			ones++
		} else if vec[i] != 0 {
			return false
		}
	}
	return ones >= e.quorum.QuorumSize()
}

func (e *Engine) checkPredicateLocked(ep int, vec []int) bool {
	if !e.ValidateProposalVector(vec) {
		return false
	}
	w := e.deliveredRBC[ep]
	if len(w) < e.n {
		return false
	}
	for i := 0; i < e.n; i++ {
		if vec[i] == 1 && !w[i] {
			return false
		}
	}
	return true
}

// CheckPredicate checks the full ACS external predicate Q(W_j, W) from Paper Figure 5.
func (e *Engine) CheckPredicate(ep int, vec []int) bool {
	e.mu.Lock()
	ok := e.checkPredicateLocked(ep, vec)
	e.mu.Unlock()
	return ok
}

func (e *Engine) QueryStatus(instanceID int) bool {
	e.mu.Lock()
	inst, ok := e.instances[instanceID]
	delivered := ok && inst.delivered
	e.mu.Unlock()
	return delivered
}

func (e *Engine) QueryReq(instanceID int) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	inst, ok := e.instances[instanceID]
	if !ok || !inst.delivered || len(inst.committedHash) == 0 {
		return nil
	}
	return utils.CopyBytes(inst.committedHash)
}

// QueryVal returns a copy of T_i[instanceID] (nil if T_i[instanceID] == \bot).
func (e *Engine) QueryVal(instanceID int) []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	inst, ok := e.instances[instanceID]
	if !ok || inst.receivedVec == nil {
		return nil
	}
	return utils.CopyIntSlice(inst.receivedVec)
}

func (e *Engine) flushOutbox(out []message.WRBCMessage) {
	for i := range out {
		raw, err := out[i].Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[WRBC Error] failed to serialize message: %v", err))
			continue
		}
		e.transport.Broadcast(message.RBC, raw)
	}
}

func (e *Engine) acceptSendLocked(m message.WRBCMessage, out *[]message.WRBCMessage) {
	inst := e.getOrCreateLocked(m.Instance)
	if inst.echoSent {
		return
	}
	inst.echoSent = true

	vecCopy := utils.CopyIntSlice(m.Value)
	valHash := ComputeVectorHash(m.Instance, vecCopy)
	if inst.delivered {
		if bytes.Equal(inst.committedHash, valHash) {
			inst.receivedVec = vecCopy
		}
	} else {
		inst.receivedVec = vecCopy
	}

	*out = append(*out, message.WRBCMessage{
		Mtype:    message.RBC_ECHO,
		Instance: m.Instance,
		Source:   e.nodeID,
		Hash:     valHash,
		Epoch:    m.Epoch,
	})
}

func (e *Engine) evaluatePendingForEpochLocked(ep int, out *[]message.WRBCMessage) {
	if ep > e.curEpoch {
		return
	}
	byInst := e.pendingSends[ep]
	if len(byInst) == 0 {
		return
	}
	for ins, m := range byInst {
		inst := e.getOrCreateLocked(ins)
		if inst.echoSent {
			delete(byInst, ins)
			continue
		}
		if e.checkPredicateLocked(ep, m.Value) {
			delete(byInst, ins)
			e.acceptSendLocked(m, out)
		}
	}
	if len(byInst) == 0 {
		delete(e.pendingSends, ep)
	}
}

func (e *Engine) certifiedPeerEpochLocked() int {
	if len(e.peerMaxEpoch) == 0 {
		return 0
	}
	s := e.quorum.SQuorumSize()
	if s <= 0 || s > len(e.peerMaxEpoch) {
		return 0
	}
	tmp := make([]int, len(e.peerMaxEpoch))
	copy(tmp, e.peerMaxEpoch)
	sort.Sort(sort.Reverse(sort.IntSlice(tmp)))
	return tmp[s-1]
}

func (e *Engine) activeHorizonLocked() int {
	base := e.curEpoch
	if base <= 0 {
		base = 1
	}
	return base + wrbcFutureActiveWindow
}

func (e *Engine) certifiedHorizonLocked() int {
	base := e.curEpoch
	if cert := e.certifiedPeerEpochLocked(); cert > base {
		base = cert
	}
	if base <= 0 {
		base = 1
	}
	return base + wrbcFutureActiveWindow
}

func (e *Engine) enqueueFutureLocked(src int, m message.WRBCMessage) {
	if src < 0 || src >= len(e.futureByPeer) {
		return
	}
	k := wrbcFutureKey{epoch: m.Epoch, instance: m.Instance, mtype: m.Mtype}
	if _, exists := e.futureByPeer[src][k]; exists {
		return
	}
	certHorizon := e.certifiedHorizonLocked()
	if m.Epoch > certHorizon {
		uncertCount := 0
		for _, existingKey := range e.futureOrder[src] {
			if existingKey.epoch > certHorizon {
				uncertCount++
			}
		}
		if uncertCount >= wrbcUncertifiedCapPerPeer {
			maxIdx := -1
			maxEp := m.Epoch
			for idx, existingKey := range e.futureOrder[src] {
				if existingKey.epoch > certHorizon && existingKey.epoch > maxEp {
					maxEp = existingKey.epoch
					maxIdx = idx
				}
			}
			if maxIdx < 0 {
				return
			}
			evictKey := e.futureOrder[src][maxIdx]
			delete(e.futureByPeer[src], evictKey)
			e.futureOrder[src] = append(e.futureOrder[src][:maxIdx], e.futureOrder[src][maxIdx+1:]...)
		}
	}
	if len(e.futureOrder[src]) >= wrbcMaxFutureBufferedPerPeer {
		maxIdx := -1
		maxEp := m.Epoch
		for idx, existingKey := range e.futureOrder[src] {
			if existingKey.epoch > maxEp {
				maxEp = existingKey.epoch
				maxIdx = idx
			}
		}
		if maxIdx < 0 {
			return
		}
		evictKey := e.futureOrder[src][maxIdx]
		delete(e.futureByPeer[src], evictKey)
		e.futureOrder[src] = append(e.futureOrder[src][:maxIdx], e.futureOrder[src][maxIdx+1:]...)
	}
	cp := m
	cp.Hash = utils.CopyBytes(m.Hash)
	cp.Value = utils.CopyIntSlice(m.Value)
	e.futureByPeer[src][k] = cp
	e.futureOrder[src] = append(e.futureOrder[src], k)
}

func (e *Engine) drainReadyFutureLocked(horizon int) []message.WRBCMessage {
	var ready []message.WRBCMessage
	for src := 0; src < len(e.futureOrder); src++ {
		if len(e.futureOrder[src]) == 0 {
			continue
		}
		keep := e.futureOrder[src][:0]
		for _, k := range e.futureOrder[src] {
			if e.minActiveEpoch > 0 && k.epoch < e.minActiveEpoch {
				delete(e.futureByPeer[src], k)
				continue
			}
			if k.epoch <= horizon {
				if msg, ok := e.futureByPeer[src][k]; ok {
					ready = append(ready, msg)
					delete(e.futureByPeer[src], k)
				}
				continue
			}
			keep = append(keep, k)
		}
		e.futureOrder[src] = keep
	}
	return ready
}

// SetEpoch advances the active epoch and immediately re-evaluates any buffered early SEND/future messages.
func (e *Engine) SetEpoch(ep int) {
	var out []message.WRBCMessage
	var ready []message.WRBCMessage
	e.mu.Lock()
	if ep > e.curEpoch {
		e.curEpoch = ep
	}
	for bufferedEpoch := range e.pendingSends {
		if bufferedEpoch <= e.curEpoch {
			e.evaluatePendingForEpochLocked(bufferedEpoch, &out)
		}
	}
	ready = e.drainReadyFutureLocked(e.activeHorizonLocked())
	e.mu.Unlock()
	e.flushOutbox(out)
	for _, rm := range ready {
		e.dispatchVerified(rm)
	}
}

// UpdateDelivered updates local replica's delivered ECRBC vector W for epoch ep
// and immediately triggers ECHO for any buffered WRBC SEND whose Q(W_j, W) is now satisfied.
func (e *Engine) UpdateDelivered(ep int, deliveredVec []int) {
	var out []message.WRBCMessage
	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	w := e.deliveredRBC[ep]
	if len(w) < e.n {
		w = make([]bool, e.n)
		e.deliveredRBC[ep] = w
	}
	changed := false
	for i := 0; i < len(deliveredVec) && i < e.n; i++ {
		if deliveredVec[i] == 1 && !w[i] {
			w[i] = true
			changed = true
		}
	}
	if changed {
		e.evaluatePendingForEpochLocked(ep, &out)
	}
	e.mu.Unlock()

	e.flushOutbox(out)
}

// Start broadcasts (SEND, input) for WRBC_instanceID in epoch.
func (e *Engine) Start(epoch int, instanceID int, input []int) {
	e.SetEpoch(epoch)
	msg := message.WRBCMessage{
		Mtype:    message.RBC_SEND,
		Instance: instanceID,
		Source:   e.nodeID,
		Value:    utils.CopyIntSlice(input),
		Epoch:    epoch,
	}
	e.flushOutbox([]message.WRBCMessage{msg})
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
	if m.Source < 0 || (e.n > 0 && int(m.Source) >= e.n) {
		return
	}
	if m.Epoch <= 0 || (e.n > 0 && (m.Instance < e.n*m.Epoch || m.Instance >= e.n*(m.Epoch+1))) {
		return
	}
	if m.Mtype == message.RBC_SEND && e.n > 0 && int64(m.Instance-e.n*m.Epoch) != m.Source {
		return
	}
	if !e.crypto.VerifyMAC(m.Source, env.Msg, env.Sig) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid WRBC MAC from node %d", m.Source))
		return
	}

	var processNow bool
	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	src := int(m.Source)
	if src >= 0 && src < len(e.peerMaxEpoch) && m.Epoch > e.peerMaxEpoch[src] {
		e.peerMaxEpoch[src] = m.Epoch
	}
	if e.curEpoch > 0 && m.Epoch > e.activeHorizonLocked() {
		e.enqueueFutureLocked(src, m)
	} else {
		processNow = true
	}
	e.mu.Unlock()

	if processNow {
		e.dispatchVerified(m)
	}
}

func (e *Engine) dispatchVerified(m message.WRBCMessage) {
	switch m.Mtype {
	case message.RBC_SEND:
		e.handleSend(m)
	case message.RBC_ECHO:
		e.handleEcho(m)
	case message.RBC_READY:
		e.handleReady(m)
	}
}

func (e *Engine) handleSend(m message.WRBCMessage) {
	expectedSender := m.Instance - e.n*m.Epoch
	if expectedSender < 0 || expectedSender >= e.n || int64(expectedSender) != m.Source {
		return
	}
	if !e.ValidateProposalVector(m.Value) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[WRBC Security] rejecting invalid vector from node %d for instance %d", m.Source, m.Instance))
		return
	}

	var out []message.WRBCMessage
	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	inst := e.getOrCreateLocked(m.Instance)
	if inst.echoSent {
		e.mu.Unlock()
		return
	}
	if m.Epoch > e.curEpoch || !e.checkPredicateLocked(m.Epoch, m.Value) {
		if e.pendingSends[m.Epoch] == nil {
			e.pendingSends[m.Epoch] = make(map[int]message.WRBCMessage)
		}
		if _, alreadyCached := e.pendingSends[m.Epoch][m.Instance]; !alreadyCached {
			mCopy := m
			mCopy.Value = utils.CopyIntSlice(m.Value)
			e.pendingSends[m.Epoch][m.Instance] = mCopy
		}
		e.mu.Unlock()
		return
	}
	e.acceptSendLocked(m, &out)
	e.mu.Unlock()

	e.flushOutbox(out)
}

func (e *Engine) buildReadyLocked(inst *wrbcInstance, m message.WRBCMessage) []message.WRBCMessage {
	if inst.readySent {
		return nil
	}
	inst.readySent = true
	return []message.WRBCMessage{{
		Mtype:    message.RBC_READY,
		Instance: m.Instance,
		Source:   e.nodeID,
		Hash:     utils.CopyBytes(m.Hash),
		Epoch:    m.Epoch,
	}}
}

func (e *Engine) handleEcho(m message.WRBCMessage) {
	if len(m.Hash) != 32 {
		return
	}
	qkey := wrbcQuorumKey(m.Instance, m.Hash)

	var out []message.WRBCMessage
	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	inst := e.getOrCreateLocked(m.Instance)
	inst.recordQuorumKey(qkey)
	e.quorum.Add(m.Source, qkey, quorum.PP)
	if e.quorum.CheckQuorum(qkey, quorum.PP) {
		out = e.buildReadyLocked(inst, m)
	}
	e.mu.Unlock()

	e.flushOutbox(out)
}

func (e *Engine) handleReady(m message.WRBCMessage) {
	if len(m.Hash) != 32 {
		return
	}
	qkey := wrbcQuorumKey(m.Instance, m.Hash)

	var out []message.WRBCMessage
	var deliveredNow bool
	var committedHash []byte
	var cb broadcast.DeliveryHandler

	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	inst := e.getOrCreateLocked(m.Instance)
	inst.recordQuorumKey(qkey)
	e.quorum.Add(m.Source, qkey, quorum.CM)
	if e.quorum.CheckSmallQuorum(qkey, quorum.CM) {
		out = e.buildReadyLocked(inst, m)
	}
	if e.quorum.CheckQuorum(qkey, quorum.CM) && !inst.delivered {
		if len(out) == 0 && !inst.readySent {
			out = e.buildReadyLocked(inst, m)
		}
		hashCopy := utils.CopyBytes(m.Hash)
		inst.committedHash = hashCopy

		// Paper Figure 3 lines 35-36: if Hash(T_i[j]) != h then T_i[j] <- \bot
		if inst.receivedVec != nil {
			localHash := ComputeVectorHash(m.Instance, inst.receivedVec)
			if !bytes.Equal(localHash, hashCopy) {
				inst.receivedVec = nil
			}
		}
		inst.delivered = true
		deliveredNow = true
		committedHash = utils.CopyBytes(hashCopy)
		cb = e.onDeliver
	}
	e.mu.Unlock()

	e.flushOutbox(out)
	if deliveredNow && cb != nil {
		cb(m.Epoch, m.Instance, committedHash)
	}
}

func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 || e.n <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if oldEpoch+1 > e.minActiveEpoch {
		e.minActiveEpoch = oldEpoch + 1
	}
	for src := 0; src < len(e.futureOrder); src++ {
		if len(e.futureOrder[src]) == 0 {
			continue
		}
		keep := e.futureOrder[src][:0]
		for _, k := range e.futureOrder[src] {
			if k.epoch <= oldEpoch {
				delete(e.futureByPeer[src], k)
			} else {
				keep = append(keep, k)
			}
		}
		e.futureOrder[src] = keep
	}
	for ep := range e.deliveredRBC {
		if ep <= oldEpoch {
			delete(e.deliveredRBC, ep)
		}
	}
	for ep := range e.pendingSends {
		if ep <= oldEpoch {
			delete(e.pendingSends, ep)
		}
	}
	for i := 0; i < e.n; i++ {
		ins := i + e.n*oldEpoch
		if inst, ok := e.instances[ins]; ok {
			for _, qk := range inst.usedQuorumKeys {
				e.quorum.Clear(qk)
			}
			delete(e.instances, ins)
		}
	}
}
