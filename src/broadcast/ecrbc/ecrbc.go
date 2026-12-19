package ecrbc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"github.com/klauspost/reedsolomon"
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
	futureActiveWindow             = 32
	maxUncertifiedFutureEpochsPeer = 4
	maxCertifiedFutureEpochsPeer   = 128
)

type ecrbcFutureKey struct {
	epoch    int
	instance int
	mtype    message.TypeOfMessage
}

type ecrbcInstance struct {
	echoSent         bool
	readySent        bool
	delivered        bool
	readyQuorumRoot  []byte
	deliveredPayload []byte
	shardsByRoot     map[string][][]byte
	shardCountByRoot map[string]int
	ownFragByRoot    map[string][]byte
	decodedByRoot    map[string][]byte
	usedQuorumKeys   []string
}

func newECRBCInstance() *ecrbcInstance {
	return &ecrbcInstance{
		shardsByRoot:     make(map[string][][]byte),
		shardCountByRoot: make(map[string]int),
		ownFragByRoot:    make(map[string][]byte),
		decodedByRoot:    make(map[string][]byte),
	}
}

func (inst *ecrbcInstance) recordQuorumKey(key string) {
	for _, k := range inst.usedQuorumKeys {
		if k == key {
			return
		}
	}
	inst.usedQuorumKeys = append(inst.usedQuorumKeys, key)
}

// Engine implements Cachin-Tessaro erasure-coded reliable broadcast (ECRBC).
type Engine struct {
	nodeID    int64
	selfIdx   int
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
	futureByPeer   []map[ecrbcFutureKey]message.ReplicaMessage
	futureOrder    [][]ecrbcFutureKey
	instances      map[int]*ecrbcInstance
	onDeliver      broadcast.DeliveryHandler
}

var _ broadcast.Broadcaster = (*Engine)(nil)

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
	var futMap []map[ecrbcFutureKey]message.ReplicaMessage
	var futOrd [][]ecrbcFutureKey
	if n > 0 {
		peerMax = make([]int, n)
		futMap = make([]map[ecrbcFutureKey]message.ReplicaMessage, n)
		futOrd = make([][]ecrbcFutureKey, n)
		for i := 0; i < n; i++ {
			futMap[i] = make(map[ecrbcFutureKey]message.ReplicaMessage)
		}
	}
	return &Engine{
		nodeID:       nodeID,
		selfIdx:      int(nodeID),
		n:            n,
		quorum:       quorum.NewQuorum(n),
		crypto:       crypto,
		transport:    transport,
		log:          log,
		verbose:      verbose,
		peerMaxEpoch: peerMax,
		futureByPeer: futMap,
		futureOrder:  futOrd,
		instances:    make(map[int]*ecrbcInstance),
	}
}

func (e *Engine) SetDeliveryHandler(fn broadcast.DeliveryHandler) {
	e.mu.Lock()
	e.onDeliver = fn
	e.mu.Unlock()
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
	return base + futureActiveWindow
}

func (e *Engine) certifiedHorizonLocked() int {
	base := e.curEpoch
	if cert := e.certifiedPeerEpochLocked(); cert > base {
		base = cert
	}
	if base <= 0 {
		base = 1
	}
	return base + futureActiveWindow
}

func (e *Engine) enqueueFutureLocked(src int, m message.ReplicaMessage) {
	if src < 0 || src >= len(e.futureByPeer) {
		return
	}
	k := ecrbcFutureKey{epoch: m.Epoch, instance: m.Instance, mtype: m.Mtype}
	if _, exists := e.futureByPeer[src][k]; exists {
		return
	}
	perEpFrames := 2*e.n + 1
	if perEpFrames < 9 {
		perEpFrames = 9
	}
	certHorizon := e.certifiedHorizonLocked()
	capLimit := maxCertifiedFutureEpochsPeer * perEpFrames
	if m.Epoch > certHorizon {
		uncertCap := maxUncertifiedFutureEpochsPeer * perEpFrames
		uncertCount := 0
		for _, existingKey := range e.futureOrder[src] {
			if existingKey.epoch > certHorizon {
				uncertCount++
			}
		}
		if uncertCount >= uncertCap {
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
	if len(e.futureOrder[src]) >= capLimit {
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
	cp.Payload = utils.CopyBytes(m.Payload)
	e.futureByPeer[src][k] = cp
	e.futureOrder[src] = append(e.futureOrder[src], k)
}

func (e *Engine) drainReadyFutureLocked(horizon int) []message.ReplicaMessage {
	var ready []message.ReplicaMessage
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

func (e *Engine) SetEpoch(ep int) {
	var ready []message.ReplicaMessage
	e.mu.Lock()
	if ep > e.curEpoch {
		e.curEpoch = ep
	}
	ready = e.drainReadyFutureLocked(e.activeHorizonLocked())
	e.mu.Unlock()

	for _, rm := range ready {
		e.dispatchVerified(rm)
	}
}

func (e *Engine) getOrCreateLocked(instanceID int) *ecrbcInstance {
	inst, ok := e.instances[instanceID]
	if !ok {
		inst = newECRBCInstance()
		e.instances[instanceID] = inst
	}
	return inst
}

func quorumKey(instanceID int, root []byte) string {
	return fmt.Sprintf("%d:%x", instanceID, root)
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
	if !ok || !inst.delivered || inst.deliveredPayload == nil {
		return nil
	}
	return utils.CopyBytes(inst.deliveredPayload)
}

// Start Reed-Solomon encodes input into n shards, builds an index-bound Merkle tree,
// and scatters per-recipient RBC_SEND messages.
func (e *Engine) Start(epoch int, instanceID int, input []byte) {
	e.SetEpoch(epoch)

	shards, ok := ErasureEncoding(input, e.quorum.SQuorumSize(), e.n)
	if !ok {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Error] ErasureEncoding failed for instance %d", instanceID))
		return
	}
	root, proofs := cryptolib.BuildMerkleTree(shards)
	if len(root) == 0 || len(proofs) != len(shards) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Error] BuildMerkleTree failed for instance %d", instanceID))
		return
	}

	perNodeMsgs := make([][]byte, len(shards))
	for idx, frag := range shards {
		fm := message.FragMessage{
			RawData:      frag,
			MerkleBranch: proofs[idx],
		}
		fmBytes, err := fm.Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Error] FragMessage serialize failed: %v", err))
			return
		}
		msg := message.ReplicaMessage{
			Mtype:    message.RBC_SEND,
			Instance: instanceID,
			Source:   e.nodeID,
			Hash:     root,
			Payload:  fmBytes,
			Epoch:    epoch,
		}
		raw, err := msg.Serialize()
		if err != nil {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Error] ReplicaMessage serialize failed: %v", err))
			return
		}
		perNodeMsgs[idx] = raw
	}
	e.transport.Scatter(message.ECRBC, perNodeMsgs)
}

func (e *Engine) storeVerifiedShardLocked(instanceID int, inst *ecrbcInstance, root []byte, shardIdx int, rawShard []byte) {
	if shardIdx < 0 || shardIdx >= e.n {
		return
	}
	rkey := string(root)
	table := inst.shardsByRoot[rkey]
	if table == nil {
		table = make([][]byte, e.n)
		inst.shardsByRoot[rkey] = table
	}
	if table[shardIdx] == nil {
		table[shardIdx] = utils.CopyBytes(rawShard)
		inst.shardCountByRoot[rkey]++
	}
	if _, already := inst.decodedByRoot[rkey]; already {
		return
	}
	if inst.shardCountByRoot[rkey] >= e.quorum.SQuorumSize() {
		allShards, payload, ok := DecodeData(table, e.quorum.SQuorumSize(), e.n)
		if !ok {
			return
		}
		recomputedRoot, proofs := cryptolib.BuildMerkleTree(allShards)
		if !bytes.Equal(recomputedRoot, root) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Security] reconstructed shards for instance %d do not match Merkle root", instanceID))
			return
		}
		inst.decodedByRoot[rkey] = payload
		if e.selfIdx >= 0 && e.selfIdx < e.n {
			if _, hasOwn := inst.ownFragByRoot[rkey]; !hasOwn {
				fm := message.FragMessage{
					RawData:      allShards[e.selfIdx],
					MerkleBranch: proofs[e.selfIdx],
				}
				if ser, err := fm.Serialize(); err == nil {
					inst.ownFragByRoot[rkey] = ser
				}
			}
		}
	}
}

func (e *Engine) tryDeliverLocked(instanceID int, ep int, inst *ecrbcInstance) (bool, []byte, broadcast.DeliveryHandler) {
	if inst.delivered || len(inst.readyQuorumRoot) == 0 {
		return false, nil, nil
	}
	payload, ok := inst.decodedByRoot[string(inst.readyQuorumRoot)]
	if !ok {
		return false, nil, nil
	}
	inst.delivered = true
	inst.deliveredPayload = payload
	// Free intermediate shard buffers once delivered.
	inst.shardsByRoot = nil
	inst.shardCountByRoot = nil

	return true, utils.CopyBytes(payload), e.onDeliver
}

func (e *Engine) buildReadyLocked(instanceID int, ep int, inst *ecrbcInstance, root []byte) *message.ReplicaMessage {
	if inst.readySent {
		return nil
	}
	inst.readySent = true
	ownFrag := inst.ownFragByRoot[string(root)]
	return &message.ReplicaMessage{
		Mtype:    message.RBC_READY,
		Instance: instanceID,
		Source:   e.nodeID,
		Hash:     utils.CopyBytes(root),
		Payload:  utils.CopyBytes(ownFrag),
		Epoch:    ep,
	}
}

func (e *Engine) broadcastMsg(m *message.ReplicaMessage) {
	if m == nil {
		return
	}
	raw, err := m.Serialize()
	if err != nil {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Error] failed to serialize message: %v", err))
		return
	}
	e.transport.Broadcast(message.ECRBC, raw)
}

func (e *Engine) HandleMsg(signed []byte) {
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
	if m.Epoch <= 0 || (e.n > 0 && (m.Instance < e.n*m.Epoch || m.Instance >= e.n*(m.Epoch+1))) {
		return
	}
	if m.Mtype == message.RBC_SEND && e.n > 0 && int64(m.Instance-e.n*m.Epoch) != m.Source {
		return
	}
	if !e.crypto.VerifyMAC(m.Source, env.Msg, env.Sig) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid ECRBC MAC from node %d", m.Source))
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

func (e *Engine) dispatchVerified(m message.ReplicaMessage) {
	switch m.Mtype {
	case message.RBC_SEND:
		e.handleSend(m)
	case message.RBC_ECHO:
		e.handleEcho(m)
	case message.RBC_READY:
		e.handleReady(m)
	}
}

func (e *Engine) handleSend(m message.ReplicaMessage) {
	expectedSender := m.Instance - e.n*m.Epoch
	if expectedSender < 0 || expectedSender >= e.n || int64(expectedSender) != m.Source {
		return
	}
	if len(m.Hash) != 32 || len(m.Payload) == 0 {
		return
	}
	fm, err := message.DeserializeFragMessage(m.Payload)
	if err != nil {
		return
	}
	if !cryptolib.VerifyMerkleProof(m.Hash, e.selfIdx, e.n, fm.RawData, fm.MerkleBranch) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Security] invalid Merkle proof in SEND from node %d for instance %d", m.Source, m.Instance))
		return
	}

	var echoOut *message.ReplicaMessage
	var deliveredNow bool
	var deliveredPayload []byte
	var cb broadcast.DeliveryHandler

	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	inst := e.getOrCreateLocked(m.Instance)
	if inst.delivered || inst.echoSent {
		e.mu.Unlock()
		return
	}
	inst.echoSent = true
	payloadCopy := utils.CopyBytes(m.Payload)
	inst.ownFragByRoot[string(m.Hash)] = payloadCopy
	e.storeVerifiedShardLocked(m.Instance, inst, m.Hash, e.selfIdx, fm.RawData)
	deliveredNow, deliveredPayload, cb = e.tryDeliverLocked(m.Instance, m.Epoch, inst)
	echoOut = &message.ReplicaMessage{
		Mtype:    message.RBC_ECHO,
		Instance: m.Instance,
		Source:   e.nodeID,
		Hash:     utils.CopyBytes(m.Hash),
		Payload:  payloadCopy,
		Epoch:    m.Epoch,
	}
	e.mu.Unlock()

	e.broadcastMsg(echoOut)
	if deliveredNow && cb != nil {
		cb(m.Epoch, m.Instance, deliveredPayload)
	}
}

func (e *Engine) handleEcho(m message.ReplicaMessage) {
	if len(m.Hash) != 32 || len(m.Payload) == 0 {
		return
	}
	fm, err := message.DeserializeFragMessage(m.Payload)
	if err != nil {
		return
	}
	senderIdx := int(m.Source)
	if !cryptolib.VerifyMerkleProof(m.Hash, senderIdx, e.n, fm.RawData, fm.MerkleBranch) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Security] invalid Merkle proof in ECHO from node %d for instance %d", m.Source, m.Instance))
		return
	}

	qkey := quorumKey(m.Instance, m.Hash)
	rkey := string(m.Hash)

	var readyOut *message.ReplicaMessage
	var deliveredNow bool
	var deliveredPayload []byte
	var cb broadcast.DeliveryHandler

	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	inst := e.getOrCreateLocked(m.Instance)
	inst.recordQuorumKey(qkey)
	if !inst.delivered {
		e.storeVerifiedShardLocked(m.Instance, inst, m.Hash, senderIdx, fm.RawData)
	}
	e.quorum.Add(m.Source, qkey, quorum.PP)
	if e.quorum.CheckQuorum(qkey, quorum.PP) && !inst.readySent {
		_, validCodeword := inst.decodedByRoot[rkey]
		if validCodeword || (inst.delivered && bytes.Equal(inst.readyQuorumRoot, m.Hash)) {
			readyOut = e.buildReadyLocked(m.Instance, m.Epoch, inst, m.Hash)
		}
	}
	deliveredNow, deliveredPayload, cb = e.tryDeliverLocked(m.Instance, m.Epoch, inst)
	e.mu.Unlock()

	e.broadcastMsg(readyOut)
	if deliveredNow && cb != nil {
		cb(m.Epoch, m.Instance, deliveredPayload)
	}
}

func (e *Engine) handleReady(m message.ReplicaMessage) {
	if len(m.Hash) != 32 {
		return
	}
	senderIdx := int(m.Source)
	var validFrag []byte
	var hasValidFrag bool
	if len(m.Payload) > 0 {
		fm, err := message.DeserializeFragMessage(m.Payload)
		if err != nil {
			return
		}
		if !cryptolib.VerifyMerkleProof(m.Hash, senderIdx, e.n, fm.RawData, fm.MerkleBranch) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[ECRBC Security] invalid Merkle proof in READY from node %d for instance %d", m.Source, m.Instance))
			return
		}
		validFrag = fm.RawData
		hasValidFrag = true
	}

	qkey := quorumKey(m.Instance, m.Hash)

	var readyOut *message.ReplicaMessage
	var deliveredNow bool
	var deliveredPayload []byte
	var cb broadcast.DeliveryHandler

	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	inst := e.getOrCreateLocked(m.Instance)
	inst.recordQuorumKey(qkey)
	if hasValidFrag && !inst.delivered {
		e.storeVerifiedShardLocked(m.Instance, inst, m.Hash, senderIdx, validFrag)
	}
	e.quorum.Add(m.Source, qkey, quorum.CM)
	if e.quorum.CheckSmallQuorum(qkey, quorum.CM) && !inst.readySent {
		readyOut = e.buildReadyLocked(m.Instance, m.Epoch, inst, m.Hash)
	}
	if e.quorum.CheckQuorum(qkey, quorum.CM) && len(inst.readyQuorumRoot) == 0 {
		inst.readyQuorumRoot = utils.CopyBytes(m.Hash)
	}
	deliveredNow, deliveredPayload, cb = e.tryDeliverLocked(m.Instance, m.Epoch, inst)
	e.mu.Unlock()

	e.broadcastMsg(readyOut)
	if deliveredNow && cb != nil {
		cb(m.Epoch, m.Instance, deliveredPayload)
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

// PaddingInput pads *input with trailing zero bytes so len(*input) is an exact multiple of size.
func PaddingInput(input *[]byte, size int) {
	if size <= 0 {
		return
	}
	remainder := len(*input) % size
	if remainder == 0 {
		return
	}
	padLen := size - remainder
	*input = append(*input, make([]byte, padLen)...)
}

var rsEncoderCache sync.Map

type rsKey struct {
	data   int
	parity int
}

func getRSEncoder(dataShards int, parityShards int) (reedsolomon.Encoder, bool) {
	if dataShards <= 0 || parityShards <= 0 {
		return nil, false
	}
	key := rsKey{data: dataShards, parity: parityShards}
	if cached, ok := rsEncoderCache.Load(key); ok {
		return cached.(reedsolomon.Encoder), true
	}
	enc, err := reedsolomon.New(dataShards, parityShards)
	if err != nil {
		return nil, false
	}
	actual, _ := rsEncoderCache.LoadOrStore(key, enc)
	return actual.(reedsolomon.Encoder), true
}

// ErasureEncoding prepends an 8-byte big-endian payload length header, pads to a multiple
// of dataShards, and Reed-Solomon encodes into totalShards equal-sized shards.
func ErasureEncoding(input []byte, dataShards int, totalShards int) ([][]byte, bool) {
	if dataShards <= 0 || totalShards <= dataShards {
		return nil, false
	}
	enc, ok := getRSEncoder(dataShards, totalShards-dataShards)
	if !ok {
		return nil, false
	}

	rawLen := 8 + len(input)
	rem := rawLen % dataShards
	paddedLen := rawLen
	if rem != 0 {
		paddedLen += dataShards - rem
	}
	shardSize := paddedLen / dataShards
	slab := make([]byte, totalShards*shardSize)
	binary.BigEndian.PutUint64(slab[0:8], uint64(len(input)))
	copy(slab[8:rawLen], input)

	data := make([][]byte, totalShards)
	for i := 0; i < totalShards; i++ {
		data[i] = slab[i*shardSize : (i+1)*shardSize : (i+1)*shardSize]
	}
	if err := enc.Encode(data); err != nil {
		return nil, false
	}
	return data, true
}

// DecodeData reconstructs all totalShards shards from >= dataShards shards, verifies parity,
// and extracts the exact original payload using the 8-byte length prefix.
func DecodeData(data [][]byte, dataShards int, totalShards int) ([][]byte, []byte, bool) {
	if dataShards <= 0 || totalShards <= dataShards || len(data) != totalShards {
		return nil, nil, false
	}
	shardSize := -1
	avail := 0
	for i := 0; i < totalShards; i++ {
		if data[i] != nil {
			if len(data[i]) == 0 {
				return nil, nil, false
			}
			if shardSize == -1 {
				shardSize = len(data[i])
			} else if len(data[i]) != shardSize {
				return nil, nil, false
			}
			avail++
		}
	}
	if avail < dataShards || shardSize <= 0 {
		return nil, nil, false
	}

	shards := make([][]byte, totalShards)
	for i := 0; i < totalShards; i++ {
		if data[i] != nil {
			shards[i] = utils.CopyBytes(data[i])
		}
	}

	enc, ok := getRSEncoder(dataShards, totalShards-dataShards)
	if !ok {
		return nil, nil, false
	}
	if err := enc.Reconstruct(shards); err != nil {
		return nil, nil, false
	}
	if ok, err := enc.Verify(shards); err != nil || !ok {
		return nil, nil, false
	}

	totalDataBytes := dataShards * shardSize
	if totalDataBytes < 8 {
		return nil, nil, false
	}
	framed := make([]byte, 0, totalDataBytes)
	for i := 0; i < dataShards; i++ {
		framed = append(framed, shards[i]...)
	}

	origLen := binary.BigEndian.Uint64(framed[0:8])
	if origLen > uint64(len(framed)-8) {
		return nil, nil, false
	}
	for i := 8 + int(origLen); i < len(framed); i++ {
		if framed[i] != 0 {
			return nil, nil, false
		}
	}
	payload := make([]byte, int(origLen))
	copy(payload, framed[8:8+int(origLen)])
	return shards, payload, true
}
