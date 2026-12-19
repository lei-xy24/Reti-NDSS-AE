package apdb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sync"
)

// Lock is the compact ~90-byte dispersal certificate produced by APDB.PD (JUMBO Section VI Def. 5).
type Lock struct {
	Dealer int64
	Root   []byte
	QC     *bls.QC
}

type recastState struct {
	requested bool
	sent      bool
	shards    [][]byte
	seen      map[int64]bool
	count     int
	completed bool
	valid     bool
	payload   []byte
	done      chan struct{}
}

func newRecastState(n int) *recastState {
	return &recastState{
		shards: make([][]byte, n),
		seen:   make(map[int64]bool),
		done:   make(chan struct{}),
	}
}

type dealerState struct {
	storeReceived bool
	storedRoot    []byte
	storedShard   []byte
	storedBranch  [][]byte

	ownRoot      []byte
	storedShares map[int64][]byte
	lockQC       *bls.QC
	lockDone     chan struct{}

	recasts map[string]*recastState
}

func newDealerState() *dealerState {
	return &dealerState{
		storedShares: make(map[int64][]byte),
		lockDone:     make(chan struct{}),
		recasts:      make(map[string]*recastState),
	}
}

type pdKey struct {
	epoch  int
	dealer int64
}

// Engine implements Asynchronous Provable Dispersal Broadcast (APDB = PD + RC, JUMBO Section VI Def. 5).
type Engine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	mu             sync.Mutex
	states         map[pdKey]*dealerState
	minActiveEpoch int
}

func NewEngine(
	nodeID int64,
	n int,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	return &Engine{
		nodeID:    nodeID,
		n:         n,
		q:         quorum.NewParams(n),
		crypto:    crypto,
		transport: transport,
		log:       log,
		states:    make(map[pdKey]*dealerState),
	}
}

func (e *Engine) getDealerLocked(epoch int, dealer int64) *dealerState {
	k := pdKey{epoch: epoch, dealer: dealer}
	ds, ok := e.states[k]
	if !ok {
		ds = newDealerState()
		e.states[k] = ds
	}
	return ds
}

func (e *Engine) getRecastLocked(ds *dealerState, rootKey string) *recastState {
	rc, ok := ds.recasts[rootKey]
	if !ok {
		rc = newRecastState(e.n)
		ds.recasts[rootKey] = rc
	}
	return rc
}

// ValidateLock checks JUMBO APDB ValidateLock(lock) and ensures lock.Dealer is not in excluded.
func (e *Engine) ValidateLock(epoch int, lock Lock, excluded map[int64]bool) bool {
	if lock.Dealer < 0 || int(lock.Dealer) >= e.n || len(lock.Root) != sha256.Size || lock.QC == nil {
		return false
	}
	if excluded != nil && excluded[lock.Dealer] {
		return false
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return false
	}
	return blsKS.VerifyQC(bls.FormatAPDBStoredMsg(epoch, lock.Dealer, lock.Root), e.q.QuorumSize(), lock.QC)
}

// Disperse executes the 2-step PD subprotocol (Scatter STORE -> unicast STORED -> combine 2f+1 Lock).
func (e *Engine) Disperse(ctx context.Context, epoch int, payload []byte) (Lock, error) {
	if epoch <= 0 || len(payload) == 0 {
		return Lock{}, fmt.Errorf("invalid APDB.Disperse epoch=%d len=%d", epoch, len(payload))
	}
	dataShards := e.q.SQuorumSize()
	shards, ok := ecrbc.ErasureEncoding(payload, dataShards, e.n)
	if !ok || len(shards) != e.n {
		return Lock{}, fmt.Errorf("APDB erasure encoding failed")
	}
	root, proofs := cryptolib.BuildMerkleTree(shards)

	e.mu.Lock()
	if e.minActiveEpoch > 0 && epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return Lock{}, fmt.Errorf("stale APDB epoch %d", epoch)
	}
	ds := e.getDealerLocked(epoch, e.nodeID)
	ds.ownRoot = utils.CopyBytes(root)
	doneCh := ds.lockDone
	e.mu.Unlock()

	perNodeMsgs := make([][]byte, e.n)
	for j := 0; j < e.n; j++ {
		m := message.APDBMessage{
			Mtype:    message.APDB_STORE,
			Instance: epoch,
			Source:   e.nodeID,
			Dealer:   e.nodeID,
			Root:     root,
			Shard:    shards[j],
			Branch:   proofs[j],
		}
		raw, err := m.Serialize()
		if err != nil {
			return Lock{}, err
		}
		perNodeMsgs[j] = raw
	}
	e.transport.Scatter(message.RBC, perNodeMsgs)

	select {
	case <-doneCh:
		e.mu.Lock()
		qc := ds.lockQC.Clone()
		rCopy := utils.CopyBytes(ds.ownRoot)
		e.mu.Unlock()
		return Lock{
			Dealer: e.nodeID,
			Root:   rCopy,
			QC:     qc,
		}, nil
	case <-ctx.Done():
		return Lock{}, ctx.Err()
	}
}

// Recast executes the RC subprotocol for a winning lock, returning (payload, valid, err).
// If the dealer dispersed inconsistent shards that fail RS decode or Merkle root re-verification,
// Recast deterministically returns (nil, false, nil) representing bottom (JUMBO Section VI Def. 5).
func (e *Engine) Recast(ctx context.Context, epoch int, lock Lock) ([]byte, bool, error) {
	if epoch <= 0 || lock.Dealer < 0 || int(lock.Dealer) >= e.n || len(lock.Root) != sha256.Size {
		return nil, false, fmt.Errorf("invalid APDB.Recast lock")
	}
	rootKey := string(lock.Root)

	var recastMsg *message.APDBMessage
	var doneCh chan struct{}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, false, fmt.Errorf("stale APDB epoch %d", epoch)
	}
	ds := e.getDealerLocked(epoch, lock.Dealer)
	rc := e.getRecastLocked(ds, rootKey)
	rc.requested = true
	if !rc.sent && ds.storeReceived && bytes.Equal(ds.storedRoot, lock.Root) && len(ds.storedShard) > 0 {
		rc.sent = true
		recastMsg = &message.APDBMessage{
			Mtype:    message.APDB_RECAST,
			Instance: epoch,
			Source:   e.nodeID,
			Dealer:   lock.Dealer,
			Root:     utils.CopyBytes(ds.storedRoot),
			Shard:    utils.CopyBytes(ds.storedShard),
			Branch:   ds.storedBranch,
		}
	}
	doneCh = rc.done
	e.mu.Unlock()

	if recastMsg != nil {
		if raw, err := recastMsg.Serialize(); err == nil {
			e.transport.Broadcast(message.RBC, raw)
		}
	}

	select {
	case <-doneCh:
		e.mu.Lock()
		valid := rc.valid
		var out []byte
		if valid {
			out = utils.CopyBytes(rc.payload)
		}
		e.mu.Unlock()
		return out, valid, nil
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (e *Engine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeAPDBMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Instance <= 0 || msg.Source < 0 || int(msg.Source) >= e.n || msg.Dealer < 0 || int(msg.Dealer) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid APDB MAC from node %d", msg.Source))
		return
	}

	switch msg.Mtype {
	case message.APDB_STORE:
		e.handleStore(msg)
	case message.APDB_STORED:
		e.handleStored(msg)
	case message.APDB_RECAST:
		e.handleRecast(msg)
	}
}

func (e *Engine) handleStore(msg message.APDBMessage) {
	if msg.Source != msg.Dealer || len(msg.Root) != sha256.Size || len(msg.Shard) == 0 {
		return
	}
	if !cryptolib.VerifyMerkleProof(msg.Root, int(e.nodeID), e.n, msg.Shard, msg.Branch) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[APDB Security] invalid Merkle proof in STORE from node %d", msg.Source))
		return
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return
	}
	share := blsKS.Sign(bls.FormatAPDBStoredMsg(msg.Instance, msg.Dealer, msg.Root))
	if len(share) == 0 {
		return
	}

	var sendStored bool
	var lateRecast *message.APDBMessage

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Instance < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	ds := e.getDealerLocked(msg.Instance, msg.Dealer)
	if !ds.storeReceived {
		ds.storeReceived = true
		ds.storedRoot = utils.CopyBytes(msg.Root)
		ds.storedShard = utils.CopyBytes(msg.Shard)
		branchCopy := make([][]byte, len(msg.Branch))
		for i := range msg.Branch {
			branchCopy[i] = utils.CopyBytes(msg.Branch[i])
		}
		ds.storedBranch = branchCopy
		sendStored = true

		// If Recast was already invoked locally before STORE arrived, broadcast our RECAST shard now!
		rc := e.getRecastLocked(ds, string(msg.Root))
		if rc.requested && !rc.sent && !rc.completed {
			rc.sent = true
			lateRecast = &message.APDBMessage{
				Mtype:    message.APDB_RECAST,
				Instance: msg.Instance,
				Source:   e.nodeID,
				Dealer:   msg.Dealer,
				Root:     utils.CopyBytes(msg.Root),
				Shard:    utils.CopyBytes(msg.Shard),
				Branch:   branchCopy,
			}
		}
	}
	e.mu.Unlock()

	if sendStored {
		storedMsg := message.APDBMessage{
			Mtype:    message.APDB_STORED,
			Instance: msg.Instance,
			Source:   e.nodeID,
			Dealer:   msg.Dealer,
			Root:     utils.CopyBytes(msg.Root),
			SigShare: share,
		}
		if raw, err := storedMsg.Serialize(); err == nil {
			e.transport.SendTo(msg.Dealer, message.RBC, raw)
		}
	}
	if lateRecast != nil {
		if raw, err := lateRecast.Serialize(); err == nil {
			e.transport.Broadcast(message.RBC, raw)
		}
	}
}

func (e *Engine) handleStored(msg message.APDBMessage) {
	if msg.Dealer != e.nodeID || len(msg.Root) != sha256.Size || len(msg.SigShare) != bls.SigSize {
		return
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil || blsKS.IsBlocked(msg.Source) {
		return
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Instance < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	ds := e.getDealerLocked(msg.Instance, e.nodeID)
	if ds.lockQC != nil {
		e.mu.Unlock()
		return
	}
	if len(ds.ownRoot) > 0 && !bytes.Equal(ds.ownRoot, msg.Root) {
		e.mu.Unlock()
		return
	}
	if _, dup := ds.storedShares[msg.Source]; dup {
		e.mu.Unlock()
		return
	}
	ds.storedShares[msg.Source] = utils.CopyBytes(msg.SigShare)
	if len(ds.ownRoot) == 0 || len(ds.storedShares) < e.q.QuorumSize() {
		e.mu.Unlock()
		return
	}
	sharesSnap := make(map[int64][]byte, len(ds.storedShares))
	for id, s := range ds.storedShares {
		sharesSnap[id] = s
	}
	rootSnap := utils.CopyBytes(ds.ownRoot)
	e.mu.Unlock()

	qc, evicted, ok := blsKS.TryAggregateQC(bls.FormatAPDBStoredMsg(msg.Instance, e.nodeID, rootSnap), e.q.QuorumSize(), sharesSnap)

	e.mu.Lock()
	ds = e.getDealerLocked(msg.Instance, e.nodeID)
	for _, bad := range evicted {
		delete(ds.storedShares, bad)
	}
	if ok && ds.lockQC == nil {
		ds.lockQC = qc
		ds.storedShares = nil
		close(ds.lockDone)
	}
	e.mu.Unlock()
}

func (e *Engine) handleRecast(msg message.APDBMessage) {
	if len(msg.Root) != sha256.Size || len(msg.Shard) == 0 {
		return
	}
	if !cryptolib.VerifyMerkleProof(msg.Root, int(msg.Source), e.n, msg.Shard, msg.Branch) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[APDB Security] invalid Merkle proof in RECAST from node %d", msg.Source))
		return
	}

	rootKey := string(msg.Root)
	dataShards := e.q.SQuorumSize()

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Instance < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	ds := e.getDealerLocked(msg.Instance, msg.Dealer)
	rc := e.getRecastLocked(ds, rootKey)
	if rc.completed || rc.seen[msg.Source] {
		e.mu.Unlock()
		return
	}
	rc.seen[msg.Source] = true
	rc.shards[int(msg.Source)] = utils.CopyBytes(msg.Shard)
	rc.count++
	if rc.count < dataShards {
		e.mu.Unlock()
		return
	}
	shardsSnap := make([][]byte, e.n)
	for i := 0; i < e.n; i++ {
		if rc.shards[i] != nil {
			shardsSnap[i] = utils.CopyBytes(rc.shards[i])
		}
	}
	expectedRoot := utils.CopyBytes(msg.Root)
	e.mu.Unlock()

	reconstructedShards, decoded, decOK := ecrbc.DecodeData(shardsSnap, dataShards, e.n)
	valid := false
	if decOK {
		recomputedRoot, _ := cryptolib.BuildMerkleTree(reconstructedShards)
		if bytes.Equal(recomputedRoot, expectedRoot) {
			valid = true
		}
	}

	e.mu.Lock()
	if e.minActiveEpoch == 0 || msg.Instance >= e.minActiveEpoch {
		ds = e.getDealerLocked(msg.Instance, msg.Dealer)
		rc = e.getRecastLocked(ds, rootKey)
		if !rc.completed {
			rc.completed = true
			rc.valid = valid
			if valid {
				rc.payload = decoded
			}
			rc.shards = nil
			close(rc.done)
		}
	}
	e.mu.Unlock()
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
	for k := range e.states {
		if k.epoch <= oldEpoch {
			delete(e.states, k)
		}
	}
}
