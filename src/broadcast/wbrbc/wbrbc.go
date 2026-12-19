package wbrbc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sort"
	"sync"
	"time"
)

const MaxFutureSlotWindow = 512

// ProgressHandler is notified whenever the contiguous wr-delivered slot vector current_i advances.
type ProgressHandler func(current []int)

// ComputeSlotHash returns SHA256("FINNG-WBRBC-V1" || uint64(sender) || uint64(slot) || payload).
func ComputeSlotHash(sender int64, slot int, payload []byte) []byte {
	h := sha256.New()
	h.Write([]byte("FINNG-WBRBC-V1"))
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], uint64(sender))
	binary.BigEndian.PutUint64(hdr[8:16], uint64(slot))
	h.Write(hdr[:])
	h.Write(payload)
	return h.Sum(nil)
}

type slotKey struct {
	sender int64
	slot   int
}

type cachedRSTree struct {
	root   []byte
	shards [][]byte
	proofs [][][]byte
}

type slotInstance struct {
	echoSent      bool
	readySent     bool
	wrDelivered   bool
	payloadReady  bool
	committedHash []byte
	payload       []byte

	wrDone      chan struct{}
	payloadDone chan struct{}

	pullRequested   bool
	pullShards      map[string][][]byte
	pullShardCounts map[string]int
	helperTree      *cachedRSTree
	usedQuorumKeys  []string
}

func newSlotInstance() *slotInstance {
	return &slotInstance{
		wrDone:          make(chan struct{}),
		payloadDone:     make(chan struct{}),
		pullShards:      make(map[string][][]byte),
		pullShardCounts: make(map[string]int),
	}
}

func (inst *slotInstance) recordQuorumKey(qk string) {
	for _, existing := range inst.usedQuorumKeys {
		if existing == qk {
			return
		}
	}
	inst.usedQuorumKeys = append(inst.usedQuorumKeys, qk)
}

type unicastItem struct {
	dest int64
	msg  message.WBRBCMessage
}

// Engine executes n concurrent multi-shot wBRBC chains (one per sender P_j, slots s = 1, 2, ...)
// along with adaptive-secure Reed-Solomon + Merkle proof pulling for missing payloads.
type Engine struct {
	nodeID       int64
	n            int
	quorum       *quorum.Quorum
	crypto       *cryptolib.Crypto
	transport    communication.Transport
	log          *logging.Logger
	verbose      bool
	fairnessBeta float64

	mu                   sync.Mutex
	slots                map[slotKey]*slotInstance
	current              []int                              // contiguous wr-delivered slot height per sender
	ordered              []int                              // last MVBA-ordered slot height per sender
	minActiveSlot        []int                              // pruned slot watermark per sender
	knownNonEmptySlot    []int                              // highest observed non-empty tx slot per sender
	wakeCh               chan struct{}
	pendingFairnessSends map[slotKey]message.WBRBCMessage   // buffered VALs awaiting speed-limit window
	onProgress           ProgressHandler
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
	return &Engine{
		nodeID:               nodeID,
		n:                    n,
		quorum:               quorum.NewQuorum(n),
		crypto:               crypto,
		transport:            transport,
		log:                  log,
		verbose:              verbose,
		fairnessBeta:         fairnessBeta,
		slots:                make(map[slotKey]*slotInstance),
		current:              make([]int, n),
		ordered:              make([]int, n),
		minActiveSlot:        make([]int, n),
		knownNonEmptySlot:    make([]int, n),
		wakeCh:               make(chan struct{}, 1),
		pendingFairnessSends: make(map[slotKey]message.WBRBCMessage),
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

// NeedsIdleCarrierSlot reports whether any sender has an unordered non-empty wBRBC slot
// while this replica's own chain has not yet contributed 1 wr-delivered slot beyond ordered[self].
func (e *Engine) NeedsIdleCarrierSlot() bool {
	selfIdx := int(e.nodeID)
	if selfIdx < 0 || selfIdx >= e.n {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	hasUnorderedTx := false
	for j := 0; j < e.n; j++ {
		if e.knownNonEmptySlot[j] > e.ordered[j] {
			hasUnorderedTx = true
			break
		}
	}
	if !hasUnorderedTx {
		return false
	}
	if e.current[selfIdx] < e.knownNonEmptySlot[selfIdx] {
		return true
	}
	return e.current[selfIdx] <= e.ordered[selfIdx]
}

func (e *Engine) SetProgressHandler(fn ProgressHandler) {
	e.mu.Lock()
	e.onProgress = fn
	e.mu.Unlock()
}

func slotQuorumKey(sender int64, slot int, hash []byte) string {
	return fmt.Sprintf("%d:%d:%x", sender, slot, hash)
}

func (e *Engine) getOrCreateLocked(k slotKey) *slotInstance {
	inst, ok := e.slots[k]
	if !ok {
		inst = newSlotInstance()
		e.slots[k] = inst
	}
	return inst
}

func (e *Engine) isPrunedOrOutOfRangeLocked(sender int64, slot int) bool {
	if sender < 0 || int(sender) >= e.n || slot <= 0 {
		return true
	}
	idx := int(sender)
	if slot <= e.minActiveSlot[idx] {
		return true
	}
	base := e.current[idx]
	if e.ordered[idx] > base {
		base = e.ordered[idx]
	}
	return slot > base+MaxFutureSlotWindow
}

// isFairnessHaltedLocked implements JUMBO §VI-A broadcast speed limit:
// delta_j = current[j] - ordered[j], delta = (f+1)-th smallest of {delta_m}.
// If fairnessBeta > 0 && delta_j > 0 && fairnessBeta * delta_j >= delta, halt voting on sender j.
func (e *Engine) isFairnessHaltedLocked(senderIdx int) bool {
	if e.fairnessBeta <= 0 {
		return false
	}
	deltaJ := e.current[senderIdx] - e.ordered[senderIdx]
	if deltaJ <= 0 {
		return false
	}
	deltas := make([]int, e.n)
	for i := 0; i < e.n; i++ {
		d := e.current[i] - e.ordered[i]
		if d < 0 {
			d = 0
		}
		deltas[i] = d
	}
	sort.Ints(deltas)
	f := e.quorum.FSize()
	if f >= len(deltas) {
		return false
	}
	baseline := float64(deltas[f])
	return e.fairnessBeta*float64(deltaJ) >= baseline
}

func (e *Engine) flushOutbox(broadcasts []message.WBRBCMessage, unicasts []unicastItem) {
	for i := range broadcasts {
		raw, err := broadcasts[i].Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[wBRBC Error] serialize broadcast failed: %v", err))
			continue
		}
		e.transport.Broadcast(message.ECRBC, raw)
	}
	for i := range unicasts {
		raw, err := unicasts[i].msg.Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[wBRBC Error] serialize unicast failed: %v", err))
			continue
		}
		e.transport.SendTo(unicasts[i].dest, message.ECRBC, raw)
	}
}

func (e *Engine) acceptSendLocked(m message.WBRBCMessage, out *[]message.WBRBCMessage) {
	k := slotKey{sender: m.BroadcastSender, slot: m.Slot}
	inst := e.getOrCreateLocked(k)
	if inst.echoSent {
		return
	}
	inst.echoSent = true
	if int(m.BroadcastSender) >= 0 && int(m.BroadcastSender) < e.n && len(m.Payload) > 1 && m.Slot > e.knownNonEmptySlot[int(m.BroadcastSender)] {
		e.knownNonEmptySlot[int(m.BroadcastSender)] = m.Slot
	}

	payloadCopy := utils.CopyBytes(m.Payload)
	valHash := ComputeSlotHash(m.BroadcastSender, m.Slot, payloadCopy)

	if inst.wrDelivered {
		if bytes.Equal(inst.committedHash, valHash) && !inst.payloadReady {
			inst.payload = payloadCopy
			inst.payloadReady = true
			inst.pullShards = nil
			inst.pullShardCounts = nil
			close(inst.payloadDone)
		}
	} else {
		inst.payload = payloadCopy
	}

	*out = append(*out, message.WBRBCMessage{
		Mtype:           message.RBC_ECHO,
		Source:          e.nodeID,
		BroadcastSender: m.BroadcastSender,
		Slot:            m.Slot,
		Hash:            valHash,
	})
}

func (e *Engine) drainFairnessBufferLocked(out *[]message.WBRBCMessage) {
	if e.fairnessBeta <= 0 || len(e.pendingFairnessSends) == 0 {
		return
	}
	for k, m := range e.pendingFairnessSends {
		if e.isPrunedOrOutOfRangeLocked(k.sender, k.slot) {
			delete(e.pendingFairnessSends, k)
			continue
		}
		if !e.isFairnessHaltedLocked(int(k.sender)) {
			delete(e.pendingFairnessSends, k)
			e.acceptSendLocked(m, out)
		}
	}
}

// CurrentVector returns a snapshot of the contiguous wr-delivered slot heights [c_0, ..., c_{n-1}].
func (e *Engine) CurrentVector() []int {
	e.mu.Lock()
	cp := utils.CopyIntSlice(e.current)
	e.mu.Unlock()
	return cp
}

// SetOrdered updates the MVBA-ordered watermark vector and unblocks any speed-limited broadcasts.
func (e *Engine) SetOrdered(newOrdered []int) {
	var out []message.WBRBCMessage
	e.mu.Lock()
	for i := 0; i < e.n && i < len(newOrdered); i++ {
		if newOrdered[i] > e.ordered[i] {
			e.ordered[i] = newOrdered[i]
		}
	}
	e.drainFairnessBufferLocked(&out)
	e.mu.Unlock()

	e.flushOutbox(out, nil)
	e.signalWake()
}

// PruneCommittedSlots garbage-collects slots <= ordered[j] - keepWindow once older blocks are finalized.
func (e *Engine) PruneCommittedSlots(ordered []int, keepWindow int) {
	if keepWindow < 0 {
		keepWindow = 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	for j := 0; j < e.n && j < len(ordered); j++ {
		cutoff := ordered[j] - keepWindow
		if cutoff <= e.minActiveSlot[j] {
			continue
		}
		e.minActiveSlot[j] = cutoff
	}
	for k, inst := range e.slots {
		if int(k.sender) >= 0 && int(k.sender) < e.n && k.slot <= e.minActiveSlot[int(k.sender)] {
			for _, qk := range inst.usedQuorumKeys {
				e.quorum.Clear(qk)
			}
			delete(e.slots, k)
		}
	}
	for k := range e.pendingFairnessSends {
		if int(k.sender) >= 0 && int(k.sender) < e.n && k.slot <= e.minActiveSlot[int(k.sender)] {
			delete(e.pendingFairnessSends, k)
		}
	}
}

// StartSlot initiates VAL broadcast for (self, slot) without blocking.
func (e *Engine) StartSlot(slot int, payload []byte) {
	if int(e.nodeID) >= 0 && int(e.nodeID) < e.n && len(payload) > 1 {
		e.mu.Lock()
		if slot > e.knownNonEmptySlot[int(e.nodeID)] {
			e.knownNonEmptySlot[int(e.nodeID)] = slot
		}
		e.mu.Unlock()
	}
	msg := message.WBRBCMessage{
		Mtype:           message.RBC_SEND,
		Source:          e.nodeID,
		BroadcastSender: e.nodeID,
		Slot:            slot,
		Payload:         utils.CopyBytes(payload),
	}
	e.flushOutbox([]message.WBRBCMessage{msg}, nil)
}

// BroadcastSlotAndWait broadcasts VAL(self, slot, payload) and blocks until (self, slot) wr-delivers locally.
func (e *Engine) BroadcastSlotAndWait(ctx context.Context, slot int, payload []byte) error {
	k := slotKey{sender: e.nodeID, slot: slot}
	e.mu.Lock()
	inst := e.getOrCreateLocked(k)
	wrDone := inst.wrDone
	e.mu.Unlock()

	e.StartSlot(slot, payload)

	select {
	case <-wrDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WaitOrPullPayload ensures (sender, slot) has wr-delivered and returns its verified payload,
// invoking the Reed-Solomon + Merkle pull mechanism if only the hash digest was delivered locally.
func (e *Engine) WaitOrPullPayload(ctx context.Context, sender int64, slot int) ([]byte, error) {
	if sender < 0 || int(sender) >= e.n || slot <= 0 {
		return nil, fmt.Errorf("invalid (sender=%d, slot=%d)", sender, slot)
	}
	k := slotKey{sender: sender, slot: slot}

	e.mu.Lock()
	if slot <= e.minActiveSlot[int(sender)] {
		e.mu.Unlock()
		return nil, fmt.Errorf("slot (%d, %d) already pruned", sender, slot)
	}
	inst := e.getOrCreateLocked(k)
	if inst.payloadReady {
		cp := utils.CopyBytes(inst.payload)
		e.mu.Unlock()
		return cp, nil
	}
	wrDone := inst.wrDone
	payloadDone := inst.payloadDone
	e.mu.Unlock()

	// Step 1: ensure wr-deliver has established the agreed 32-byte commitment hash h_{j,s}.
	select {
	case <-wrDone:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	// Step 2: check if payload is already present; otherwise broadcast PULL_REQ and wait for RS reconstruction.
	sendPull := func(force bool) {
		var out []message.WBRBCMessage
		e.mu.Lock()
		curInst, ok := e.slots[k]
		if ok && curInst.wrDelivered && !curInst.payloadReady && (!curInst.pullRequested || force) {
			curInst.pullRequested = true
			out = append(out, message.WBRBCMessage{
				Mtype:           message.WBRBC_PULL_REQ,
				Source:          e.nodeID,
				BroadcastSender: sender,
				Slot:            slot,
				Hash:            utils.CopyBytes(curInst.committedHash),
			})
		}
		e.mu.Unlock()
		e.flushOutbox(out, nil)
	}

	sendPull(false)

	retryTicker := time.NewTicker(200 * time.Millisecond)
	defer retryTicker.Stop()

	for {
		select {
		case <-payloadDone:
			e.mu.Lock()
			var cp []byte
			if curInst, ok := e.slots[k]; ok && curInst.payloadReady {
				cp = utils.CopyBytes(curInst.payload)
			}
			e.mu.Unlock()
			return cp, nil
		case <-retryTicker.C:
			sendPull(true)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (e *Engine) HandleMsg(signed []byte) {
	env, err := message.DeserializeMessageWithSignature(signed)
	if err != nil {
		return
	}
	m, err := message.DeserializeWBRBCMessage(env.Msg)
	if err != nil {
		return
	}
	if m.Source < 0 || int(m.Source) >= e.n {
		return
	}
	if m.BroadcastSender < 0 || int(m.BroadcastSender) >= e.n || m.Slot <= 0 {
		return
	}
	if !e.crypto.VerifyMAC(m.Source, env.Msg, env.Sig) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid wBRBC MAC from node %d", m.Source))
		return
	}

	switch m.Mtype {
	case message.RBC_SEND:
		e.handleSend(m)
	case message.RBC_ECHO:
		e.handleEcho(m)
	case message.RBC_READY:
		e.handleReady(m)
	case message.WBRBC_PULL_REQ:
		e.handlePullReq(m)
	case message.WBRBC_PULL_RESP:
		e.handlePullResp(m)
	}
}

func (e *Engine) handleSend(m message.WBRBCMessage) {
	if m.Source != m.BroadcastSender || len(m.Payload) == 0 {
		return
	}

	var out []message.WBRBCMessage
	e.mu.Lock()
	if e.isPrunedOrOutOfRangeLocked(m.BroadcastSender, m.Slot) {
		e.mu.Unlock()
		return
	}
	k := slotKey{sender: m.BroadcastSender, slot: m.Slot}
	inst := e.getOrCreateLocked(k)
	if inst.echoSent {
		e.mu.Unlock()
		return
	}
	if e.isFairnessHaltedLocked(int(m.BroadcastSender)) {
		if _, exists := e.pendingFairnessSends[k]; !exists {
			mCopy := m
			mCopy.Payload = utils.CopyBytes(m.Payload)
			e.pendingFairnessSends[k] = mCopy
		}
		e.mu.Unlock()
		return
	}
	e.acceptSendLocked(m, &out)
	e.mu.Unlock()

	e.flushOutbox(out, nil)
	e.signalWake()
}

func (e *Engine) buildReadyLocked(inst *slotInstance, m message.WBRBCMessage) []message.WBRBCMessage {
	if inst.readySent {
		return nil
	}
	inst.readySent = true
	return []message.WBRBCMessage{{
		Mtype:           message.RBC_READY,
		Source:          e.nodeID,
		BroadcastSender: m.BroadcastSender,
		Slot:            m.Slot,
		Hash:            utils.CopyBytes(m.Hash),
	}}
}

func (e *Engine) handleEcho(m message.WBRBCMessage) {
	if len(m.Hash) != 32 {
		return
	}
	qkey := slotQuorumKey(m.BroadcastSender, m.Slot, m.Hash)

	var out []message.WBRBCMessage
	e.mu.Lock()
	if e.isPrunedOrOutOfRangeLocked(m.BroadcastSender, m.Slot) {
		e.mu.Unlock()
		return
	}
	inst := e.getOrCreateLocked(slotKey{sender: m.BroadcastSender, slot: m.Slot})
	inst.recordQuorumKey(qkey)
	e.quorum.Add(m.Source, qkey, quorum.PP)
	if e.quorum.CheckQuorum(qkey, quorum.PP) {
		out = e.buildReadyLocked(inst, m)
	}
	e.mu.Unlock()

	e.flushOutbox(out, nil)
	e.signalWake()
}

func (e *Engine) handleReady(m message.WBRBCMessage) {
	if len(m.Hash) != 32 {
		return
	}
	qkey := slotQuorumKey(m.BroadcastSender, m.Slot, m.Hash)

	var out []message.WBRBCMessage
	var progressSnap []int
	var cb ProgressHandler

	e.mu.Lock()
	if e.isPrunedOrOutOfRangeLocked(m.BroadcastSender, m.Slot) {
		e.mu.Unlock()
		return
	}
	k := slotKey{sender: m.BroadcastSender, slot: m.Slot}
	inst := e.getOrCreateLocked(k)
	inst.recordQuorumKey(qkey)
	e.quorum.Add(m.Source, qkey, quorum.CM)
	if e.quorum.CheckSmallQuorum(qkey, quorum.CM) {
		out = e.buildReadyLocked(inst, m)
	}
	if e.quorum.CheckQuorum(qkey, quorum.CM) && !inst.wrDelivered {
		if len(out) == 0 && !inst.readySent {
			out = e.buildReadyLocked(inst, m)
		}
		hashCopy := utils.CopyBytes(m.Hash)
		inst.committedHash = hashCopy
		inst.wrDelivered = true
		close(inst.wrDone)

		if inst.payload != nil {
			localHash := ComputeSlotHash(m.BroadcastSender, m.Slot, inst.payload)
			if bytes.Equal(localHash, hashCopy) {
				inst.payloadReady = true
				close(inst.payloadDone)
			} else {
				inst.payload = nil
			}
		}
		if !inst.payloadReady && !inst.pullRequested {
			inst.pullRequested = true
			out = append(out, message.WBRBCMessage{
				Mtype:           message.WBRBC_PULL_REQ,
				Source:          e.nodeID,
				BroadcastSender: m.BroadcastSender,
				Slot:            m.Slot,
				Hash:            utils.CopyBytes(hashCopy),
			})
		}

		// Advance contiguous current_i[sender] prefix if consecutive slots 1..s are all wr-delivered.
		sIdx := int(m.BroadcastSender)
		advanced := false
		for {
			nextSlot := e.current[sIdx] + 1
			nextInst, exists := e.slots[slotKey{sender: m.BroadcastSender, slot: nextSlot}]
			if !exists || !nextInst.wrDelivered {
				break
			}
			e.current[sIdx] = nextSlot
			advanced = true
		}
		if advanced {
			e.drainFairnessBufferLocked(&out)
			progressSnap = utils.CopyIntSlice(e.current)
			cb = e.onProgress
		}
	}
	e.mu.Unlock()

	e.flushOutbox(out, nil)
	if progressSnap != nil && cb != nil {
		cb(progressSnap)
	}
}

func (e *Engine) handlePullReq(m message.WBRBCMessage) {
	if len(m.Hash) != 32 {
		return
	}
	k := slotKey{sender: m.BroadcastSender, slot: m.Slot}

	e.mu.Lock()
	inst, ok := e.slots[k]
	if !ok || inst.payload == nil {
		e.mu.Unlock()
		return
	}
	// Ensure our stored payload actually matches the requested digest before encoding.
	if inst.wrDelivered {
		if !bytes.Equal(inst.committedHash, m.Hash) {
			e.mu.Unlock()
			return
		}
	} else if !bytes.Equal(ComputeSlotHash(m.BroadcastSender, m.Slot, inst.payload), m.Hash) {
		e.mu.Unlock()
		return
	}

	tree := inst.helperTree
	payloadCopy := utils.CopyBytes(inst.payload)
	e.mu.Unlock()

	if tree == nil {
		shards, ok := ecrbc.ErasureEncoding(payloadCopy, e.quorum.SQuorumSize(), e.n)
		if !ok {
			return
		}
		root, proofs := cryptolib.BuildMerkleTree(shards)
		if len(root) == 0 || len(proofs) != e.n {
			return
		}
		built := &cachedRSTree{
			root:   root,
			shards: shards,
			proofs: proofs,
		}
		e.mu.Lock()
		if cur, ok2 := e.slots[k]; ok2 {
			if cur.helperTree == nil {
				cur.helperTree = built
			}
			tree = cur.helperTree
		} else {
			tree = built
		}
		e.mu.Unlock()
	}

	selfIdx := int(e.nodeID)
	if selfIdx < 0 || selfIdx >= len(tree.shards) {
		return
	}
	fm := message.FragMessage{
		RawData:      tree.shards[selfIdx],
		MerkleBranch: tree.proofs[selfIdx],
	}
	fmBytes, err := fm.Serialize()
	if err != nil {
		return
	}

	resp := message.WBRBCMessage{
		Mtype:           message.WBRBC_PULL_RESP,
		Source:          e.nodeID,
		BroadcastSender: m.BroadcastSender,
		Slot:            m.Slot,
		Hash:            utils.CopyBytes(m.Hash),
		Root:            utils.CopyBytes(tree.root),
		Payload:         fmBytes,
	}
	e.flushOutbox(nil, []unicastItem{{dest: m.Source, msg: resp}})
}

func (e *Engine) handlePullResp(m message.WBRBCMessage) {
	if len(m.Hash) != 32 || len(m.Root) != 32 || len(m.Payload) == 0 {
		return
	}
	fm, err := message.DeserializeFragMessage(m.Payload)
	if err != nil {
		return
	}
	helperIdx := int(m.Source)
	if !cryptolib.VerifyMerkleProof(m.Root, helperIdx, e.n, fm.RawData, fm.MerkleBranch) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[wBRBC Security] invalid Merkle proof in PULL_RESP from node %d", m.Source))
		return
	}

	k := slotKey{sender: m.BroadcastSender, slot: m.Slot}
	rkey := string(m.Root)

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.isPrunedOrOutOfRangeLocked(m.BroadcastSender, m.Slot) {
		return
	}
	inst, ok := e.slots[k]
	if !ok || !inst.wrDelivered || inst.payloadReady {
		return
	}
	if !bytes.Equal(inst.committedHash, m.Hash) {
		return
	}
	if inst.pullShards == nil {
		inst.pullShards = make(map[string][][]byte)
		inst.pullShardCounts = make(map[string]int)
	}
	table := inst.pullShards[rkey]
	if table == nil {
		table = make([][]byte, e.n)
		inst.pullShards[rkey] = table
	}
	if table[helperIdx] == nil {
		table[helperIdx] = utils.CopyBytes(fm.RawData)
		inst.pullShardCounts[rkey]++
	}

	if inst.pullShardCounts[rkey] >= e.quorum.SQuorumSize() {
		allShards, decoded, ok := ecrbc.DecodeData(table, e.quorum.SQuorumSize(), e.n)
		if !ok {
			return
		}
		recomputedRoot, _ := cryptolib.BuildMerkleTree(allShards)
		if !bytes.Equal(recomputedRoot, m.Root) {
			return
		}
		// Cryptographically verify reconstructed payload against the agreed wBRBC commitment hash!
		if !bytes.Equal(ComputeSlotHash(m.BroadcastSender, m.Slot, decoded), inst.committedHash) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[wBRBC Security] reconstructed payload for (%d, %d) failed commitment hash check", m.BroadcastSender, m.Slot))
			return
		}
		inst.payload = decoded
		inst.payloadReady = true
		inst.pullShards = nil
		inst.pullShardCounts = nil
		close(inst.payloadDone)
	}
}
