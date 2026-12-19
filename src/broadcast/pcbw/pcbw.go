package pcbw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
)

type epochRecord struct {
	proposeSenders  map[int64]struct{}
	proposeQuorum   bool
	proposeQuorumCh chan struct{}

	sOutHash       [][]byte                           // [k] -> 32B hash
	cvHash         [][]byte                           // [k] -> 32B hash
	mHash          [][]byte                           // [k] -> 32B hash
	echoWitness    []map[string]map[int64]struct{}    // [k][hashKey][witnessID]
	confirmWitness []map[string]map[int64]struct{}    // [k][hashKey][witnessID]
	echoedByPeer   []map[int64]bool                   // [k][peerID] -> at most 1 echo accepted per peer
	confByPeer     []map[int64]bool                   // [k][peerID] -> at most 1 confirm accepted per peer

	committedCount int
	delivered      bool
	deliveredM     [][]byte
	deliveredCV    [][]byte
	deliverCh      chan struct{}
}

func newEpochRecord(n int) *epochRecord {
	ew := make([]map[string]map[int64]struct{}, n)
	cw := make([]map[string]map[int64]struct{}, n)
	ep := make([]map[int64]bool, n)
	cp := make([]map[int64]bool, n)
	for k := 0; k < n; k++ {
		ew[k] = make(map[string]map[int64]struct{})
		cw[k] = make(map[string]map[int64]struct{})
		ep[k] = make(map[int64]bool)
		cp[k] = make(map[int64]bool)
	}
	return &epochRecord{
		proposeSenders:  make(map[int64]struct{}),
		proposeQuorumCh: make(chan struct{}),
		sOutHash:        make([][]byte, n),
		cvHash:          make([][]byte, n),
		mHash:           make([][]byte, n),
		echoWitness:     ew,
		confirmWitness:  cw,
		echoedByPeer:    ep,
		confByPeer:      cp,
		deliverCh:       make(chan struct{}),
	}
}

// Engine implements the communication-efficient hash-based Parallel Consistent Broadcast with Weak Agreed Set
// (PCBW_r, SQ Fig. 9 & Fig. 13) with Section 5 contiguous hash-chained batch processing.
type Engine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	proto     message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	mu               sync.Mutex
	cond             *sync.Cond
	minActiveEpoch   int
	maxPeerEpoch     int
	epochs           map[int]*epochRecord
	mySentEH         map[int]map[int]bool // [epoch][proposer] -> already queued in EH
	mySentCH         map[int]map[int]bool // [epoch][proposer] -> already queued in CH
	pendingEH        []message.PCBWHashItem
	pendingCH        []message.PCBWHashItem

	contigProposed    []int                         // [sender] -> highest contiguously accepted epoch
	maxSenderNonEmpty []int                         // [sender] -> highest accepted epoch carrying a non-empty Batch
	maxNonEmptyEpoch  int                           // highest accepted epoch carrying a non-empty Batch
	minKeptSlot       []int                         // [sender] -> pruned watermark
	lastSenderHash   [][]byte                      // [sender] -> SHA256(rawProposal) at contigProposed[sender]
	pendingProposes     []map[int]message.SQMessage   // [sender][epoch] -> out-of-order buffer
	rawBySenderEpoch    []map[int][]byte              // [sender][epoch] -> serialized SQBlockProposal
	hashesBySenderEpoch []map[int][]string            // [sender][epoch] -> hash keys stored in rawByHash
	rawByHash           map[string][]byte             // string(32B hash) -> serialized SQBlockProposal

	onPeerEpoch        func(maxEpoch int)
	onSecondaryDeliver func(epoch int, proposer int)
}

func NewEngine(
	nodeID int64,
	n int,
	proto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	pendingProp := make([]map[int]message.SQMessage, n)
	rawSE := make([]map[int][]byte, n)
	hashesSE := make([]map[int][]string, n)
	for i := 0; i < n; i++ {
		pendingProp[i] = make(map[int]message.SQMessage)
		rawSE[i] = make(map[int][]byte)
		hashesSE[i] = make(map[int][]string)
	}
	eng := &Engine{
		nodeID:              nodeID,
		n:                   n,
		q:                   quorum.NewParams(n),
		proto:               proto,
		crypto:              crypto,
		transport:           transport,
		log:                 log,
		epochs:              make(map[int]*epochRecord),
		mySentEH:            make(map[int]map[int]bool),
		mySentCH:            make(map[int]map[int]bool),
		contigProposed:      make([]int, n),
		maxSenderNonEmpty:   make([]int, n),
		minKeptSlot:         make([]int, n),
		lastSenderHash:      make([][]byte, n),
		pendingProposes:     pendingProp,
		rawBySenderEpoch:    rawSE,
		hashesBySenderEpoch: hashesSE,
		rawByHash:           make(map[string][]byte),
	}
	eng.cond = sync.NewCond(&eng.mu)
	return eng
}

func (e *Engine) SetPeerEpochHandler(fn func(maxEpoch int)) {
	e.mu.Lock()
	e.onPeerEpoch = fn
	e.mu.Unlock()
}

func (e *Engine) SetSecondaryHandler(fn func(epoch int, proposer int)) {
	e.mu.Lock()
	e.onSecondaryDeliver = fn
	e.mu.Unlock()
}

func (e *Engine) getOrCreateEpochLocked(r int) (*epochRecord, bool) {
	if r <= 0 || (e.minActiveEpoch > 0 && r < e.minActiveEpoch) {
		return nil, false
	}
	rec, ok := e.epochs[r]
	if !ok {
		rec = newEpochRecord(e.n)
		e.epochs[r] = rec
	}
	return rec, true
}

func cloneHashVec(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i := range in {
		if len(in[i]) > 0 {
			cp := make([]byte, len(in[i]))
			copy(cp, in[i])
			out[i] = cp
		}
	}
	return out
}

func (e *Engine) queueEHLocked(ep int, proposer int, h []byte) {
	if e.mySentEH[ep] == nil {
		e.mySentEH[ep] = make(map[int]bool)
	}
	if e.mySentEH[ep][proposer] {
		return
	}
	e.mySentEH[ep][proposer] = true
	hCopy := make([]byte, len(h))
	copy(hCopy, h)
	e.pendingEH = append(e.pendingEH, message.PCBWHashItem{
		Epoch:    ep,
		Proposer: proposer,
		Hash:     hCopy,
	})
}

func (e *Engine) queueCHLocked(ep int, proposer int, h []byte) {
	if e.mySentCH[ep] == nil {
		e.mySentCH[ep] = make(map[int]bool)
	}
	if e.mySentCH[ep][proposer] {
		return
	}
	e.mySentCH[ep][proposer] = true
	hCopy := make([]byte, len(h))
	copy(hCopy, h)
	e.pendingCH = append(e.pendingCH, message.PCBWHashItem{
		Epoch:    ep,
		Proposer: proposer,
		Hash:     hCopy,
	})
}

func (e *Engine) addConfirmWitnessLocked(ep int, k int, h []byte, witnessID int64) {
	rec, active := e.getOrCreateEpochLocked(ep)
	if !active || k < 0 || k >= e.n || len(h) != sha256.Size {
		return
	}
	hKey := string(h)
	wSet := rec.confirmWitness[k][hKey]
	if wSet == nil {
		wSet = make(map[int64]struct{})
		rec.confirmWitness[k][hKey] = wSet
	}
	wSet[witnessID] = struct{}{}

	if len(wSet) >= e.q.QuorumSize() && len(rec.mHash[k]) == 0 && bytes.Equal(rec.cvHash[k], h) {
		hCopy := make([]byte, sha256.Size)
		copy(hCopy, h)
		rec.mHash[k] = hCopy
		rec.committedCount++

		// Controlling procedure (SQ Fig. 9 lines 150-153 & Fig. 13 lines 261-266).
		if rec.committedCount >= e.q.QuorumSize() && !rec.delivered {
			rec.delivered = true
			rec.deliveredM = cloneHashVec(rec.mHash)
			rec.deliveredCV = cloneHashVec(rec.cvHash)
			close(rec.deliverCh)
			e.cond.Broadcast()
		}
	}
}

func (e *Engine) addEchoWitnessLocked(ep int, k int, h []byte, witnessID int64) {
	rec, active := e.getOrCreateEpochLocked(ep)
	if !active || k < 0 || k >= e.n || len(h) != sha256.Size {
		return
	}
	hKey := string(h)
	wSet := rec.echoWitness[k][hKey]
	if wSet == nil {
		wSet = make(map[int64]struct{})
		rec.echoWitness[k][hKey] = wSet
	}
	wSet[witnessID] = struct{}{}

	cnt := len(wSet)
	if cnt >= e.q.SQuorumSize() && len(rec.sOutHash[k]) == 0 {
		hCopy := make([]byte, sha256.Size)
		copy(hCopy, h)
		rec.sOutHash[k] = hCopy
		e.cond.Broadcast()
		if fn := e.onSecondaryDeliver; fn != nil {
			go fn(ep, k)
		}
	}
	if cnt >= e.q.QuorumSize() && len(rec.cvHash[k]) == 0 {
		hCopy := make([]byte, sha256.Size)
		copy(hCopy, h)
		rec.cvHash[k] = hCopy
		e.queueCHLocked(ep, k, hCopy)
		e.addConfirmWitnessLocked(ep, k, hCopy, e.nodeID)
	}
}

func (e *Engine) acceptContiguousProposeLocked(sender int, msg message.SQMessage) bool {
	r := msg.Epoch
	blk, err := message.DeserializeSQBlockProposal(msg.Proposal)
	if err != nil || blk.Sender != int64(sender) || blk.Epoch != r {
		return false
	}
	if r == 1 {
		if len(blk.PrevHash) != 0 {
			return false
		}
	} else {
		if !bytes.Equal(blk.PrevHash, e.lastSenderHash[sender]) {
			e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[PCBW Security] broken hash chain from node %d at epoch %d", sender, r))
			return false
		}
	}

	sum := sha256.Sum256(msg.Proposal)
	h := sum[:]
	e.contigProposed[sender] = r
	e.lastSenderHash[sender] = h
	if len(blk.Batch) > 0 {
		if r > e.maxNonEmptyEpoch {
			e.maxNonEmptyEpoch = r
		}
		if r > e.maxSenderNonEmpty[sender] {
			e.maxSenderNonEmpty[sender] = r
		}
	}

	if r >= e.minKeptSlot[sender] {
		pCopy := make([]byte, len(msg.Proposal))
		copy(pCopy, msg.Proposal)
		hKey := string(h)
		e.rawBySenderEpoch[sender][r] = pCopy
		e.rawByHash[hKey] = pCopy
		e.recordSenderEpochHashLocked(sender, r, hKey)
	}

	if rec, active := e.getOrCreateEpochLocked(r); active {
		if _, dup := rec.proposeSenders[int64(sender)]; !dup {
			rec.proposeSenders[int64(sender)] = struct{}{}
			if !rec.proposeQuorum && len(rec.proposeSenders) >= e.q.QuorumSize() {
				rec.proposeQuorum = true
				close(rec.proposeQuorumCh)
			}
		}
		if len(rec.sOutHash[sender]) == 0 {
			hCopy := make([]byte, sha256.Size)
			copy(hCopy, h)
			rec.sOutHash[sender] = hCopy
			e.cond.Broadcast()
			if fn := e.onSecondaryDeliver; fn != nil {
				go fn(r, sender)
			}
		}
		e.queueEHLocked(r, sender, h)
		e.addEchoWitnessLocked(r, sender, h, e.nodeID)
		e.addEchoWitnessLocked(r, sender, h, int64(sender))
	}

	for _, item := range msg.EH {
		if item.Epoch <= 0 || item.Epoch > r || item.Proposer < 0 || item.Proposer >= e.n || len(item.Hash) != sha256.Size {
			continue
		}
		rec, active := e.getOrCreateEpochLocked(item.Epoch)
		if !active || rec.echoedByPeer[item.Proposer][int64(sender)] {
			continue
		}
		rec.echoedByPeer[item.Proposer][int64(sender)] = true
		e.addEchoWitnessLocked(item.Epoch, item.Proposer, item.Hash, int64(sender))
	}

	for _, item := range msg.CH {
		if item.Epoch <= 0 || item.Epoch > r || item.Proposer < 0 || item.Proposer >= e.n || len(item.Hash) != sha256.Size {
			continue
		}
		rec, active := e.getOrCreateEpochLocked(item.Epoch)
		if !active || rec.confByPeer[item.Proposer][int64(sender)] {
			continue
		}
		rec.confByPeer[item.Proposer][int64(sender)] = true
		e.addConfirmWitnessLocked(item.Epoch, item.Proposer, item.Hash, int64(sender))
	}
	return true
}

// Broadcast executes pcbw-broadcast(rawProposal) for epoch r, flushing accumulated EH and CH hashes
// for epochs <= r while retaining any witnesses for higher epochs > r until Broadcast reaches those epochs.
func (e *Engine) Broadcast(r int, rawProposal []byte) {
	e.mu.Lock()
	var eh, keepEH []message.PCBWHashItem
	for _, item := range e.pendingEH {
		if item.Epoch <= r {
			eh = append(eh, item)
		} else {
			keepEH = append(keepEH, item)
		}
	}
	e.pendingEH = keepEH

	var ch, keepCH []message.PCBWHashItem
	for _, item := range e.pendingCH {
		if item.Epoch <= r {
			ch = append(ch, item)
		} else {
			keepCH = append(keepCH, item)
		}
	}
	e.pendingCH = keepCH
	e.mu.Unlock()

	pCopy := make([]byte, len(rawProposal))
	copy(pCopy, rawProposal)
	msg := message.SQMessage{
		Mtype:    message.PCBW_PROPOSE,
		Epoch:    r,
		Source:   e.nodeID,
		Proposal: pCopy,
		EH:       eh,
		CH:       ch,
	}
	raw, err := msg.Serialize()
	if err != nil {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[PCBW Error] serialize PROPOSE failed: %v", err))
		return
	}
	e.transport.Broadcast(e.proto, raw)
}

func (e *Engine) HandleProposeMsg(msg message.SQMessage) {
	if msg.Epoch <= 0 || msg.Source < 0 || int(msg.Source) >= e.n || len(msg.Proposal) == 0 {
		return
	}
	sender := int(msg.Source)
	var peerCB func(int)
	var maxEp int

	e.mu.Lock()
	if msg.Epoch <= e.contigProposed[sender] {
		e.mu.Unlock()
		return
	}
	if msg.Epoch > e.contigProposed[sender]+256 {
		e.mu.Unlock()
		return
	}
	if _, exists := e.pendingProposes[sender][msg.Epoch]; !exists {
		e.pendingProposes[sender][msg.Epoch] = msg
	}
	prevNonEmpty := e.maxSenderNonEmpty[sender]
	for {
		nextR := e.contigProposed[sender] + 1
		pm, ok := e.pendingProposes[sender][nextR]
		if !ok {
			break
		}
		delete(e.pendingProposes[sender], nextR)
		if !e.acceptContiguousProposeLocked(sender, pm) {
			break
		}
	}
	if e.contigProposed[sender] > e.maxPeerEpoch {
		e.maxPeerEpoch = e.contigProposed[sender]
		maxEp = e.maxPeerEpoch
		peerCB = e.onPeerEpoch
	} else if e.maxSenderNonEmpty[sender] > prevNonEmpty {
		maxEp = e.maxPeerEpoch
		peerCB = e.onPeerEpoch
	}
	e.mu.Unlock()

	if peerCB != nil {
		peerCB(maxEp)
	}
}

// WaitProposeQuorum blocks until PCBW_r receives n - f PROPOSE messages (SQ Fig. 7 line 61).
func (e *Engine) WaitProposeQuorum(ctx context.Context, r int) error {
	e.mu.Lock()
	rec, active := e.getOrCreateEpochLocked(r)
	if !active {
		e.mu.Unlock()
		return fmt.Errorf("PCBW epoch %d already pruned", r)
	}
	if rec.proposeQuorum {
		e.mu.Unlock()
		return nil
	}
	ch := rec.proposeQuorumCh
	e.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WaitDeliver blocks until PCBW_r pcbw-delivers (m_vec, cv_vec) (SQ Fig. 7 line 64).
func (e *Engine) WaitDeliver(ctx context.Context, r int) ([][]byte, [][]byte, error) {
	e.mu.Lock()
	rec, active := e.getOrCreateEpochLocked(r)
	if !active {
		e.mu.Unlock()
		return nil, nil, fmt.Errorf("PCBW epoch %d already pruned", r)
	}
	if rec.delivered {
		m := cloneHashVec(rec.deliveredM)
		cv := cloneHashVec(rec.deliveredCV)
		e.mu.Unlock()
		return m, cv, nil
	}
	ch := rec.deliverCh
	e.mu.Unlock()

	select {
	case <-ch:
		e.mu.Lock()
		rec2 := e.epochs[r]
		var m, cv [][]byte
		if rec2 != nil {
			m = cloneHashVec(rec2.deliveredM)
			cv = cloneHashVec(rec2.deliveredCV)
		}
		e.mu.Unlock()
		return m, cv, nil
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// QuerySecondaryHash returns s-output_r[k] if already non-⊥, or nil otherwise.
func (e *Engine) QuerySecondaryHash(r int, k int) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec := e.epochs[r]
	if rec == nil || k < 0 || k >= len(rec.sOutHash) || len(rec.sOutHash[k]) == 0 {
		return nil
	}
	cp := make([]byte, len(rec.sOutHash[k]))
	copy(cp, rec.sOutHash[k])
	return cp
}

// QueryConfirmedHash returns cv_r[k] if already confirmed by 2f+1 ECHO witnesses, or nil otherwise.
func (e *Engine) QueryConfirmedHash(r int, k int) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec := e.epochs[r]
	if rec == nil || k < 0 || k >= len(rec.cvHash) || len(rec.cvHash[k]) == 0 {
		return nil
	}
	cp := make([]byte, len(rec.cvHash[k]))
	copy(cp, rec.cvHash[k])
	return cp
}

func (e *Engine) recordSenderEpochHashLocked(sender int, ep int, hKey string) {
	for _, existing := range e.hashesBySenderEpoch[sender][ep] {
		if existing == hKey {
			return
		}
	}
	e.hashesBySenderEpoch[sender][ep] = append(e.hashesBySenderEpoch[sender][ep], hKey)
}

// GetChainProposals retrieves stored raw SQBlockProposals for sender across [startEpoch..endEpoch]
// by verifying every backwards PrevHash link starting from endHash down to startEpoch.
func (e *Engine) GetChainProposals(sender int, startEpoch int, endEpoch int, endHash []byte) ([][]byte, bool) {
	if sender < 0 || sender >= e.n || startEpoch < 1 || endEpoch < startEpoch || len(endHash) != sha256.Size {
		return nil, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	chain := make([][]byte, endEpoch-startEpoch+1)
	wantHash := endHash
	for ep := endEpoch; ep >= startEpoch; ep-- {
		raw, exists := e.rawByHash[string(wantHash)]
		if !exists {
			cand, ok := e.rawBySenderEpoch[sender][ep]
			if !ok {
				return nil, false
			}
			sum := sha256.Sum256(cand)
			if !bytes.Equal(sum[:], wantHash) {
				return nil, false
			}
			raw = cand
		} else {
			sum := sha256.Sum256(raw)
			if !bytes.Equal(sum[:], wantHash) {
				return nil, false
			}
		}
		blk, err := message.DeserializeSQBlockProposal(raw)
		if err != nil || blk.Sender != int64(sender) || blk.Epoch != ep {
			return nil, false
		}
		if ep == 1 {
			if len(blk.PrevHash) != 0 {
				return nil, false
			}
		} else if len(blk.PrevHash) != sha256.Size {
			return nil, false
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		chain[ep-startEpoch] = cp
		wantHash = blk.PrevHash
	}
	return chain, true
}

// StoreVerifiedChain caches a hash-chain-verified slice of raw SQBlockProposals for sender [startEpoch..endEpoch]
// without overwriting conflicting already-stored primary slots, and advances contigProposed[sender] only when
// the synced range links cleanly to the local contiguous proposal prefix.
func (e *Engine) StoreVerifiedChain(sender int, startEpoch int, chain [][]byte) {
	if sender < 0 || sender >= e.n || startEpoch < 1 || len(chain) == 0 {
		return
	}
	sums := make([][sha256.Size]byte, len(chain))
	var firstPrevHash []byte
	for idx, raw := range chain {
		ep := startEpoch + idx
		blk, err := message.DeserializeSQBlockProposal(raw)
		if err != nil || blk.Sender != int64(sender) || blk.Epoch != ep {
			return
		}
		if ep == 1 {
			if len(blk.PrevHash) != 0 {
				return
			}
		} else if len(blk.PrevHash) != sha256.Size {
			return
		}
		if idx == 0 {
			firstPrevHash = blk.PrevHash
		} else if !bytes.Equal(blk.PrevHash, sums[idx-1][:]) {
			return
		}
		sums[idx] = sha256.Sum256(raw)
	}

	var peerCB func(int)
	var maxEp int

	e.mu.Lock()
	endEpoch := startEpoch + len(chain) - 1
	lastSum := sums[len(chain)-1]

	compatiblePrimary := true
	if startEpoch > 1 {
		if prevRaw, ok := e.rawBySenderEpoch[sender][startEpoch-1]; ok {
			prevSum := sha256.Sum256(prevRaw)
			if !bytes.Equal(prevSum[:], firstPrevHash) {
				compatiblePrimary = false
			}
		} else if e.contigProposed[sender] >= startEpoch-1 && len(e.lastSenderHash[sender]) == sha256.Size && e.contigProposed[sender] == startEpoch-1 {
			if !bytes.Equal(e.lastSenderHash[sender], firstPrevHash) {
				compatiblePrimary = false
			}
		}
	}
	for idx := range chain {
		ep := startEpoch + idx
		if existing, ok := e.rawBySenderEpoch[sender][ep]; ok {
			exSum := sha256.Sum256(existing)
			if !bytes.Equal(exSum[:], sums[idx][:]) {
				compatiblePrimary = false
				break
			}
		}
	}

	for idx, raw := range chain {
		ep := startEpoch + idx
		if ep >= e.minKeptSlot[sender] {
			cp := make([]byte, len(raw))
			copy(cp, raw)
			hKey := string(sums[idx][:])
			e.rawByHash[hKey] = cp
			e.recordSenderEpochHashLocked(sender, ep, hKey)
			if compatiblePrimary {
				if _, exists := e.rawBySenderEpoch[sender][ep]; !exists {
					e.rawBySenderEpoch[sender][ep] = cp
				}
			}
		}
		if compatiblePrimary {
			delete(e.pendingProposes[sender], ep)
		}
	}
	if compatiblePrimary && startEpoch <= e.contigProposed[sender]+1 && endEpoch > e.contigProposed[sender] {
		e.contigProposed[sender] = endEpoch
		hCopy := make([]byte, sha256.Size)
		copy(hCopy, lastSum[:])
		e.lastSenderHash[sender] = hCopy
		for {
			nextR := e.contigProposed[sender] + 1
			pm, ok := e.pendingProposes[sender][nextR]
			if !ok {
				break
			}
			delete(e.pendingProposes[sender], nextR)
			if !e.acceptContiguousProposeLocked(sender, pm) {
				break
			}
		}
		if e.contigProposed[sender] > e.maxPeerEpoch {
			e.maxPeerEpoch = e.contigProposed[sender]
			maxEp = e.maxPeerEpoch
			peerCB = e.onPeerEpoch
		}
	}
	e.mu.Unlock()

	if peerCB != nil {
		peerCB(maxEp)
	}
}

func (e *Engine) MaxPeerEpoch() int {
	e.mu.Lock()
	v := e.maxPeerEpoch
	e.mu.Unlock()
	return v
}

func (e *Engine) MaxNonEmptyEpoch() int {
	e.mu.Lock()
	v := e.maxNonEmptyEpoch
	e.mu.Unlock()
	return v
}

// HasUndeliveredNonEmpty reports whether any sender has a locally accepted non-empty block proposal
// above both its agreed delivered height and its unconfirmed-fallback skip watermark.
func (e *Engine) HasUndeliveredNonEmpty(delivered []int, skipDrainUpTo []int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k := 0; k < e.n; k++ {
		hi := e.maxSenderNonEmpty[k]
		if hi <= 0 {
			continue
		}
		floor := 0
		if k < len(delivered) && delivered[k] > floor {
			floor = delivered[k]
		}
		if k < len(skipDrainUpTo) && skipDrainUpTo[k] > floor {
			floor = skipDrainUpTo[k]
		}
		if hi > floor {
			return true
		}
	}
	return false
}

// PruneEpochsBefore removes completed PCBW consensus metadata for epochs < minEpoch.
func (e *Engine) PruneEpochsBefore(minEpoch int) {
	if minEpoch <= 1 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if minEpoch > e.minActiveEpoch {
		e.minActiveEpoch = minEpoch
	}
	for r := range e.epochs {
		if r < e.minActiveEpoch {
			delete(e.epochs, r)
		}
	}
	for r := range e.mySentEH {
		if r < e.minActiveEpoch {
			delete(e.mySentEH, r)
		}
	}
	for r := range e.mySentCH {
		if r < e.minActiveEpoch {
			delete(e.mySentCH, r)
		}
	}
}

// PruneSenderChainBefore frees raw block payloads for sender epochs < minSlot once delivered.
func (e *Engine) PruneSenderChainBefore(sender int, minSlot int) {
	if sender < 0 || sender >= e.n || minSlot <= 1 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if minSlot > e.minKeptSlot[sender] {
		e.minKeptSlot[sender] = minSlot
	}
	for ep, raw := range e.rawBySenderEpoch[sender] {
		if ep < e.minKeptSlot[sender] {
			sum := sha256.Sum256(raw)
			delete(e.rawByHash, string(sum[:]))
			delete(e.rawBySenderEpoch[sender], ep)
		}
	}
	for ep, keys := range e.hashesBySenderEpoch[sender] {
		if ep < e.minKeptSlot[sender] {
			for _, hKey := range keys {
				delete(e.rawByHash, hKey)
			}
			delete(e.hashesBySenderEpoch[sender], ep)
		}
	}
}
