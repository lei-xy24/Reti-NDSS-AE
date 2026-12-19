package avwbrbc

import (
	"bytes"
	"fmt"
	"bftlib/src/broadcast/wrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sort"
	"sync"
)

// DeliverHandler is notified when an avwBRBC instance wr-delivers committedHash.
// localVec is non-nil iff the replica also holds a validated pre-image matching committedHash.
type DeliverHandler func(epoch int, instanceID int, committedHash []byte, localVec []int)

type avwInstance struct {
	echoSent       bool
	readySent      bool
	delivered      bool
	committedHash  []byte
	receivedVec    []int
	usedQuorumKeys []string
}

func (inst *avwInstance) recordQuorumKey(key string) {
	for _, k := range inst.usedQuorumKeys {
		if k == key {
			return
		}
	}
	inst.usedQuorumKeys = append(inst.usedQuorumKeys, key)
}

const (
	avwFutureActiveWindow       = 32
	avwMaxFutureBufferedPerPeer = 2048
	avwUncertifiedCapPerPeer    = 64
)

type avwFutureKey struct {
	epoch    int
	instance int
	mtype    message.TypeOfMessage
}

// Engine implements JUMBO Fig. 8 Abandonable Validated Weak Byzantine Reliable Broadcast (avwBRBC)
// parameterized by FIN-NG's progress-vector predicate Q_e(prop, ordered_e, current_i).
type Engine struct {
	nodeID       int64
	n            int
	quorum       *quorum.Quorum
	crypto       *cryptolib.Crypto
	transport    communication.Transport
	log          *logging.Logger
	verbose      bool
	fairnessBeta float64

	mu              sync.Mutex
	curEpoch        int
	minActiveEpoch  int
	peerMaxEpoch    []int
	futureByPeer    []map[avwFutureKey]message.WRBCMessage
	futureOrder     [][]avwFutureKey
	currentProgress []int
	orderedByEpoch  map[int][]int
	abandoned       map[int]bool
	instances       map[int]*avwInstance
	pendingSends    map[int]map[int]message.WRBCMessage
	onDeliver       DeliverHandler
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
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	if fairnessBeta < 0 || fairnessBeta >= 1 {
		fairnessBeta = 0
	}
	var peerMax []int
	var futMap []map[avwFutureKey]message.WRBCMessage
	var futOrd [][]avwFutureKey
	if n > 0 {
		peerMax = make([]int, n)
		futMap = make([]map[avwFutureKey]message.WRBCMessage, n)
		futOrd = make([][]avwFutureKey, n)
		for i := 0; i < n; i++ {
			futMap[i] = make(map[avwFutureKey]message.WRBCMessage)
		}
	}
	return &Engine{
		nodeID:          nodeID,
		n:               n,
		quorum:          quorum.NewQuorum(n),
		crypto:          crypto,
		transport:       transport,
		log:             log,
		verbose:         verbose,
		fairnessBeta:    fairnessBeta,
		peerMaxEpoch:    peerMax,
		futureByPeer:    futMap,
		futureOrder:     futOrd,
		currentProgress: make([]int, n),
		orderedByEpoch:  make(map[int][]int),
		abandoned:       make(map[int]bool),
		instances:       make(map[int]*avwInstance),
		pendingSends:    make(map[int]map[int]message.WRBCMessage),
	}
}

func (e *Engine) SetDeliverHandler(fn DeliverHandler) {
	e.mu.Lock()
	e.onDeliver = fn
	e.mu.Unlock()
}

func (e *Engine) getOrCreateLocked(instanceID int) *avwInstance {
	inst, ok := e.instances[instanceID]
	if !ok {
		inst = &avwInstance{}
		e.instances[instanceID] = inst
	}
	return inst
}

func avwQuorumKey(instanceID int, hash []byte) string {
	return fmt.Sprintf("%d:%x", instanceID, hash)
}

// ValidateStaticLocked checks FIN-NG's static progress rules w.r.t. ordered_e:
// (1) len(vec) == n and vec[l] >= ordered_e[l] for all l;
// (2) vec[l] > ordered_e[l] for at least n - f indices l;
// (3) if fairnessBeta > 0, maxDelta <= delta_{(f+1)} / fairnessBeta.
func (e *Engine) validateStaticLocked(ep int, vec []int) (configured bool, valid bool) {
	ord, ok := e.orderedByEpoch[ep]
	if !ok {
		return false, false
	}
	if len(vec) != e.n || len(ord) != e.n {
		return true, false
	}
	inc := 0
	maxDelta := 0
	deltas := make([]int, e.n)
	for i := 0; i < e.n; i++ {
		if vec[i] < ord[i] {
			return true, false
		}
		d := vec[i] - ord[i]
		deltas[i] = d
		if d > 0 {
			inc++
		}
		if d > maxDelta {
			maxDelta = d
		}
	}
	if inc < e.quorum.QuorumSize() {
		return true, false
	}
	if e.fairnessBeta > 0 {
		sort.Ints(deltas)
		f := e.quorum.FSize()
		if f < len(deltas) {
			baseline := float64(deltas[f])
			if e.fairnessBeta*float64(maxDelta) > baseline+1e-9 {
				return true, false
			}
		}
	}
	return true, true
}

func (e *Engine) isCaughtUpLocked(vec []int) bool {
	if len(e.currentProgress) < e.n || len(vec) != e.n {
		return false
	}
	for i := 0; i < e.n; i++ {
		if e.currentProgress[i] < vec[i] {
			return false
		}
	}
	return true
}

func (e *Engine) flushOutbox(out []message.WRBCMessage) {
	for i := range out {
		raw, err := out[i].Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[avwBRBC Error] serialize failed: %v", err))
			continue
		}
		e.transport.Broadcast(message.RBC, raw)
	}
}

func (e *Engine) acceptSendLocked(m message.WRBCMessage, out *[]message.WRBCMessage) {
	inst := e.getOrCreateLocked(m.Instance)
	vecCopy := utils.CopyIntSlice(m.Value)
	valHash := wrbc.ComputeVectorHash(m.Instance, vecCopy)

	if inst.delivered {
		if bytes.Equal(inst.committedHash, valHash) && inst.receivedVec == nil {
			inst.receivedVec = vecCopy
		}
		return
	}
	if e.abandoned[m.Epoch] || inst.echoSent {
		return
	}
	inst.echoSent = true
	inst.receivedVec = vecCopy

	*out = append(*out, message.WRBCMessage{
		Mtype:    message.RBC_ECHO,
		Instance: m.Instance,
		Source:   e.nodeID,
		Hash:     valHash,
		Epoch:    m.Epoch,
	})
}

func (e *Engine) evaluatePendingEpochLocked(ep int, out *[]message.WRBCMessage) {
	byInst := e.pendingSends[ep]
	if len(byInst) == 0 {
		return
	}
	if e.abandoned[ep] {
		delete(e.pendingSends, ep)
		return
	}
	configured, _ := e.validateStaticLocked(ep, nil)
	if !configured && len(e.orderedByEpoch[ep]) == 0 {
		return
	}
	for ins, m := range byInst {
		_, staticOK := e.validateStaticLocked(ep, m.Value)
		if !staticOK {
			delete(byInst, ins)
			continue
		}
		if e.isCaughtUpLocked(m.Value) {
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
	return base + avwFutureActiveWindow
}

func (e *Engine) certifiedHorizonLocked() int {
	base := e.curEpoch
	if cert := e.certifiedPeerEpochLocked(); cert > base {
		base = cert
	}
	if base <= 0 {
		base = 1
	}
	return base + avwFutureActiveWindow
}

func (e *Engine) enqueueFutureLocked(src int, m message.WRBCMessage) {
	if src < 0 || src >= len(e.futureByPeer) {
		return
	}
	k := avwFutureKey{epoch: m.Epoch, instance: m.Instance, mtype: m.Mtype}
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
		if uncertCount >= avwUncertifiedCapPerPeer {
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
	if len(e.futureOrder[src]) >= avwMaxFutureBufferedPerPeer {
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

// ConfigureEpoch registers ordered_e for epoch ep and evaluates any early buffered VALs/future frames.
func (e *Engine) ConfigureEpoch(ep int, ordered []int) {
	var out []message.WRBCMessage
	var ready []message.WRBCMessage
	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	if ep > e.curEpoch {
		e.curEpoch = ep
	}
	e.orderedByEpoch[ep] = utils.CopyIntSlice(ordered)
	e.evaluatePendingEpochLocked(ep, &out)
	ready = e.drainReadyFutureLocked(e.activeHorizonLocked())
	e.mu.Unlock()

	e.flushOutbox(out)
	for _, rm := range ready {
		e.dispatchVerified(rm)
	}
}

// UpdateCurrentProgress updates local wBRBC progress current_i and wakes any waiting VALs.
func (e *Engine) UpdateCurrentProgress(current []int) {
	var out []message.WRBCMessage
	e.mu.Lock()
	changed := false
	for i := 0; i < e.n && i < len(current); i++ {
		if current[i] > e.currentProgress[i] {
			e.currentProgress[i] = current[i]
			changed = true
		}
	}
	if changed {
		for ep := range e.pendingSends {
			if !e.abandoned[ep] {
				e.evaluatePendingEpochLocked(ep, &out)
			}
		}
	}
	e.mu.Unlock()

	e.flushOutbox(out)
}

// AbandonEpoch implements Fig. 8 lines 17-18 (ban <- true for all n instances of epoch ep):
// stops sending new ECHOs while preserving ECHO/READY counting and weak totality.
func (e *Engine) AbandonEpoch(ep int) {
	e.mu.Lock()
	e.abandoned[ep] = true
	delete(e.pendingSends, ep)
	e.mu.Unlock()
}

func (e *Engine) Start(ep int, instanceID int, input []int) {
	msg := message.WRBCMessage{
		Mtype:    message.RBC_SEND,
		Instance: instanceID,
		Source:   e.nodeID,
		Value:    utils.CopyIntSlice(input),
		Epoch:    ep,
	}
	e.flushOutbox([]message.WRBCMessage{msg})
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

func (e *Engine) QueryVal(instanceID int) []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	inst, ok := e.instances[instanceID]
	if !ok || inst.receivedVec == nil {
		return nil
	}
	return utils.CopyIntSlice(inst.receivedVec)
}

func (e *Engine) ValidateProposal(ep int, vec []int) bool {
	e.mu.Lock()
	cfgOK, valid := e.validateStaticLocked(ep, vec)
	e.mu.Unlock()
	return cfgOK && valid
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
	if e.n > 0 && (m.Instance < e.n*m.Epoch || m.Instance >= e.n*(m.Epoch+1)) {
		return
	}
	if m.Mtype == message.RBC_SEND && e.n > 0 && int64(m.Instance-e.n*m.Epoch) != m.Source {
		return
	}
	if !e.crypto.VerifyMAC(m.Source, env.Msg, env.Sig) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid avwBRBC MAC from node %d", m.Source))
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
	if len(m.Value) != e.n {
		return
	}

	var out []message.WRBCMessage
	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	inst := e.getOrCreateLocked(m.Instance)
	if inst.delivered {
		valHash := wrbc.ComputeVectorHash(m.Instance, m.Value)
		if bytes.Equal(inst.committedHash, valHash) && inst.receivedVec == nil {
			inst.receivedVec = utils.CopyIntSlice(m.Value)
		}
		e.mu.Unlock()
		return
	}
	if e.abandoned[m.Epoch] || inst.echoSent {
		e.mu.Unlock()
		return
	}

	cfgOK, staticValid := e.validateStaticLocked(m.Epoch, m.Value)
	if cfgOK && !staticValid {
		e.mu.Unlock()
		return
	}
	if !cfgOK || !e.isCaughtUpLocked(m.Value) {
		if e.pendingSends[m.Epoch] == nil {
			e.pendingSends[m.Epoch] = make(map[int]message.WRBCMessage)
		}
		if _, exists := e.pendingSends[m.Epoch][m.Instance]; !exists {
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

func (e *Engine) buildReadyLocked(inst *avwInstance, m message.WRBCMessage) []message.WRBCMessage {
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
	qkey := avwQuorumKey(m.Instance, m.Hash)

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
	qkey := avwQuorumKey(m.Instance, m.Hash)

	var out []message.WRBCMessage
	var deliveredNow bool
	var committedHash []byte
	var localVec []int
	var cb DeliverHandler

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
		if inst.receivedVec != nil {
			if !bytes.Equal(wrbc.ComputeVectorHash(m.Instance, inst.receivedVec), hashCopy) {
				inst.receivedVec = nil
			} else {
				localVec = utils.CopyIntSlice(inst.receivedVec)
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
		cb(m.Epoch, m.Instance, committedHash, localVec)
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
	for ep := range e.orderedByEpoch {
		if ep <= oldEpoch {
			delete(e.orderedByEpoch, ep)
		}
	}
	for ep := range e.abandoned {
		if ep <= oldEpoch {
			delete(e.abandoned, ep)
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
