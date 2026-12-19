package mysticeti

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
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
	DefaultWaveLength     = 3
	DefaultNumOfProposers = 2

	maxPayloadRetentionBytes          = int64(4500) * 1024 * 1024 // 4.5 GiB dynamic payload cache budget
	minCommittedPayloadRounds         = 14
	maxCommittedPayloadRounds         = 4096
	keepCommittedHeaderRounds         = 256
	maxCommittedStubRounds            = 65536

	sigDomainPrefix = "MYSTICETI-SIG-V1:"
)

type slotKey struct {
	author int64
	round  int
}

type supportEntry struct {
	known bool
	block *Block
}

// Block represents a validated immutable DAG vertex B = (Author, Round, Hash) in Mysticeti.
type Block struct {
	Hash          [32]byte
	Author        int64
	Round         int
	Parents       []*Block
	ParentHashes  [][32]byte
	Payload       []byte
	Sig           []byte
	HasPayload    bool
	PayloadPruned bool
	Delivered     bool

	supportCache map[slotKey]supportEntry
	linkCache    map[[32]byte]bool
}

type orphanEntry struct {
	wire         message.MysticetiWireBlock
	hash         [32]byte
	fromPeer     int64
	missingCount int
}

// RoundCommit reports the deterministic decision outcome once all proposer slots of Round are decided.
type RoundCommit struct {
	Round            int
	ProposerAnchors  []*Block // nil entry for a skipped proposer slot, non-nil for Commit(b_proposer)
	OrderedBlocks    []*Block // Newly committed causal sub-DAG blocks in deterministic topological order
	HighestByReplica []int    // Highest committed block round per validator [0..n-1]
	DecideDurMs      int64    // Time spent in TryDecide + causal graph linearization
	RoundDissemDurMs int64    // 1-round DAG dissemination duration observed for Round
}

// CommitHandler is invoked sequentially in ascending round order whenever a round completes all slot decisions.
type CommitHandler func(commit RoundCommit)

// FormatBlockSigPayload formats the domain-separated message signed by Author's Bulletin-PKI ECDSA key.
func FormatBlockSigPayload(author int64, round int, hash [32]byte) []byte {
	buf := make([]byte, 0, len(sigDomainPrefix)+16+sha256.Size)
	buf = append(buf, sigDomainPrefix...)
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], uint64(author))
	binary.BigEndian.PutUint64(hdr[8:16], uint64(round))
	buf = append(buf, hdr[:]...)
	buf = append(buf, hash[:]...)
	return buf
}

// PredefinedProposer computes the deterministic round-robin validator ID for round r >= 1 and proposerOffset l >= 0.
// Matches Algorithm 2 line 17: PredefinedProposer(r_proposer + proposerOffset) = ((r - 1) + l) % n.
// For primary proposer l = 0, (r - 1) % n visits every validator consecutively regardless of parity of n,
// guaranteeing Lemma 11 (3 consecutive honest primary proposers within every 3f + 3 rounds).
func PredefinedProposer(rProposer int, proposerOffset int, n int) int64 {
	if n <= 0 {
		return 0
	}
	idx := ((rProposer - 1) + proposerOffset) % n
	if idx < 0 {
		idx += n
	}
	return int64(idx)
}

// Engine manages the uncertified Mysticeti DAG, missing-ancestor synchronization, and Mysticeti-C decision state.
type Engine struct {
	selfID    int64
	n         int
	q         quorum.Params
	dataProto message.ProtocolType
	ctrlProto message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	waveLength     int
	numOfProposers int

	mu             sync.Mutex
	blocksByHash   map[[32]byte]*Block
	rounds         map[int][]*Block
	authorsAtRound map[int]map[int64][]*Block
	ownByRound     map[int]*Block

	referencedBySelf   map[[32]byte]bool
	orphans            map[[32]byte]*orphanEntry
	dependents         map[[32]byte][][32]byte
	missingFirstSeenMs map[[32]byte]int64
	missingLastReqMs   map[[32]byte]int64
	syncRetryCount     map[[32]byte]int

	highestRound             int
	committedRound           int
	nextSlotInRound          int
	pendingRoundAnchors      []*Block
	pendingRoundOrdered      []*Block
	highestCommittedByAuthor []int
	uncommittedPayloadBlocks int

	minPayloadRound   int
	minHeaderRound    int
	minStubRound      int
	stubHashesByRound map[int][][32]byte
	maxBlockBytes     int64

	roundFirstSeenMs map[int]int64
	roundQuorumDurMs map[int]int64

	onCommit       CommitHandler
	pendingCommits []RoundCommit
	commitDraining bool
	notifyCh       chan struct{}
}

// NewEngine constructs a Mysticeti-C DAG consensus engine.
func NewEngine(
	selfID int64,
	n int,
	dataProto message.ProtocolType,
	ctrlProto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	logger *logging.Logger,
) *Engine {
	if logger == nil {
		logger = logging.NewDiscardLogger()
	}
	numProps := DefaultNumOfProposers
	if n < numProps {
		numProps = n
	}
	if numProps < 1 {
		numProps = 1
	}
	return &Engine{
		selfID:                   selfID,
		n:                        n,
		q:                        quorum.NewParams(n),
		dataProto:                dataProto,
		ctrlProto:                ctrlProto,
		crypto:                   crypto,
		transport:                transport,
		log:                      logger,
		waveLength:               DefaultWaveLength,
		numOfProposers:           numProps,
		blocksByHash:             make(map[[32]byte]*Block),
		rounds:                   make(map[int][]*Block),
		authorsAtRound:           make(map[int]map[int64][]*Block),
		ownByRound:               make(map[int]*Block),
		referencedBySelf:         make(map[[32]byte]bool),
		orphans:                  make(map[[32]byte]*orphanEntry),
		dependents:               make(map[[32]byte][][32]byte),
		missingFirstSeenMs:       make(map[[32]byte]int64),
		missingLastReqMs:         make(map[[32]byte]int64),
		syncRetryCount:           make(map[[32]byte]int),
		pendingRoundAnchors:      make([]*Block, 0, numProps),
		highestCommittedByAuthor: make([]int, n),
		minPayloadRound:          1,
		minHeaderRound:           1,
		minStubRound:             1,
		stubHashesByRound:        make(map[int][][32]byte),
		roundFirstSeenMs:         make(map[int]int64),
		roundQuorumDurMs:         make(map[int]int64),
		notifyCh:                 make(chan struct{}, 1),
	}
}

func (e *Engine) SetCommitHandler(fn CommitHandler) {
	e.mu.Lock()
	e.onCommit = fn
	e.mu.Unlock()
}

func (e *Engine) NotifyChan() <-chan struct{} {
	return e.notifyCh
}

func (e *Engine) signalNotify() {
	select {
	case e.notifyCh <- struct{}{}:
	default:
	}
}

func (e *Engine) NumOfProposers() int {
	return e.numOfProposers
}

func (e *Engine) WaveLength() int {
	return e.waveLength
}

// RoundStatus returns snapshots of DAG progress for the proposer pacing loop.
func (e *Engine) RoundStatus(prevRound int) (
	committedRound int,
	highestRound int,
	uncommittedPayloads int,
	ownPrevReady bool,
	quorumReady bool,
	primaryPresent bool,
	allProposersPresent bool,
	prevQuorumDurMs int64,
) {
	e.mu.Lock()
	defer e.mu.Unlock()

	committedRound = e.committedRound
	highestRound = e.highestRound
	uncommittedPayloads = e.uncommittedPayloadBlocks

	if prevRound <= 0 {
		ownPrevReady = true
		quorumReady = true
		primaryPresent = true
		allProposersPresent = true
		return
	}

	ownPrevReady = e.ownByRound[prevRound] != nil
	byAuthor := e.authorsAtRound[prevRound]
	quorumReady = len(byAuthor) >= e.q.QuorumSize()
	prevQuorumDurMs = e.roundQuorumDurMs[prevRound]

	allProposersPresent = true
	for l := 0; l < e.numOfProposers; l++ {
		leader := PredefinedProposer(prevRound, l, e.n)
		present := len(byAuthor[leader]) > 0
		if l == 0 {
			primaryPresent = present
		}
		if !present {
			allProposersPresent = false
		}
	}
	return
}

// PrevPrimarySupported enforces Mysticeti §II-C's second pacing wait rule:
// if a round-(prevRound-1) primary block is visible in the local DAG and not yet decided,
// advancing to prevRound+1 waits until at least 2f+1 distinct validators in prevRound support it (or timeout).
func (e *Engine) PrevPrimarySupported(prevRound int) bool {
	if prevRound <= 1 {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	rPrimary := prevRound - 1
	if rPrimary <= e.committedRound {
		return true
	}
	primaryLeader := PredefinedProposer(rPrimary, 0, e.n)
	primBlocks := e.authorsAtRound[rPrimary][primaryLeader]
	if len(primBlocks) == 0 {
		return true
	}
	votingByAuthor := e.authorsAtRound[prevRound]
	q := e.q.QuorumSize()
	if len(votingByAuthor) < q {
		return false
	}
	for _, cand := range primBlocks {
		supporters := 0
		for _, voterBlocks := range votingByAuthor {
			for _, vb := range voterBlocks {
				if isVote(vb, cand) {
					supporters++
					break
				}
			}
			if supporters >= q {
				return true
			}
		}
	}
	return false
}

// ProposeBlock constructs, signs, locally inserts, and broadcasts this validator's DAG block for round >= 1.
func (e *Engine) ProposeBlock(round int, payload []byte) ([32]byte, error) {
	var parentHashes [][32]byte

	e.mu.Lock()
	if round < 1 {
		e.mu.Unlock()
		return [32]byte{}, fmt.Errorf("invalid Mysticeti round %d", round)
	}
	if existing := e.ownByRound[round]; existing != nil {
		h := existing.Hash
		e.mu.Unlock()
		return h, nil
	}
	if round > 1 {
		ownPrev := e.ownByRound[round-1]
		if ownPrev == nil {
			e.mu.Unlock()
			return [32]byte{}, fmt.Errorf("missing own block at round %d before proposing round %d", round-1, round)
		}
		byAuthor := e.authorsAtRound[round-1]
		if len(byAuthor) < e.q.QuorumSize() {
			e.mu.Unlock()
			return [32]byte{}, fmt.Errorf("insufficient quorum at round %d: have %d, need %d", round-1, len(byAuthor), e.q.QuorumSize())
		}

		parentHashes = make([][32]byte, 0, len(byAuthor)+4)
		seenSlot := make(map[slotKey]bool, len(byAuthor)+8)

		// Section II-C invariant: first parent hash MUST point to own previous block.
		parentHashes = append(parentHashes, ownPrev.Hash)
		seenSlot[slotKey{author: e.selfID, round: round - 1}] = true

		// Include all known distinct authors from round - 1 in deterministic order.
		for a := 0; a < e.n; a++ {
			aid := int64(a)
			if aid == e.selfID {
				continue
			}
			if blks := byAuthor[aid]; len(blks) > 0 {
				parentHashes = append(parentHashes, blks[0].Hash)
				seenSlot[slotKey{author: aid, round: round - 1}] = true
			}
		}

		// Attach recent unreferenced frontier blocks from [max(1, round-4), round-2] so slightly slow honest
		// blocks are still pulled into the causal history and committed (§II-C).
		minExtraRound := round - 4
		if minExtraRound < 1 {
			minExtraRound = 1
		}
		if minExtraRound < e.minHeaderRound {
			minExtraRound = e.minHeaderRound
		}
		maxParents := 2 * e.n
		for rPrev := round - 2; rPrev >= minExtraRound && len(parentHashes) < maxParents; rPrev-- {
			byPrevAuthor := e.authorsAtRound[rPrev]
			if len(byPrevAuthor) == 0 {
				continue
			}
			for a := 0; a < e.n && len(parentHashes) < maxParents; a++ {
				aid := int64(a)
				blks := byPrevAuthor[aid]
				if len(blks) == 0 {
					continue
				}
				b0 := blks[0]
				if e.referencedBySelf[b0.Hash] || b0.Delivered {
					continue
				}
				sk := slotKey{author: aid, round: rPrev}
				if seenSlot[sk] {
					continue
				}
				parentHashes = append(parentHashes, b0.Hash)
				seenSlot[sk] = true
			}
		}

		for _, ph := range parentHashes {
			e.referencedBySelf[ph] = true
		}
	}
	e.mu.Unlock()

	var payloadCopy []byte
	if len(payload) > 0 {
		payloadCopy = make([]byte, len(payload))
		copy(payloadCopy, payload)
	}

	wb := message.MysticetiWireBlock{
		Author:  e.selfID,
		Round:   round,
		Parents: parentHashes,
		Payload: payloadCopy,
	}
	hash := wb.ComputeHash()
	if e.crypto == nil || e.crypto.ECDSA() == nil {
		return [32]byte{}, fmt.Errorf("Mysticeti requires Bulletin-PKI ECDSA keystore")
	}
	sig := e.crypto.ECDSA().Sign(FormatBlockSigPayload(e.selfID, round, hash))
	if len(sig) == 0 {
		return [32]byte{}, fmt.Errorf("ECDSA signing failed for round %d", round)
	}
	wb.Sig = sig

	if err := e.ingestVerifiedWireBlock(wb, hash, e.selfID); err != nil {
		return [32]byte{}, err
	}

	if e.transport != nil {
		msg := message.MysticetiMessage{
			Mtype:  message.MYSTICETI_BLOCK,
			Source: e.selfID,
			Block:  wb,
		}
		if raw, err := msg.Serialize(); err == nil {
			e.transport.Broadcast(e.dataProto, raw)
		}
	}
	return hash, nil
}

// unwrapAuthenticatedFrame verifies the pairwise HMAC transport envelope and decodes MysticetiMessage.
func (e *Engine) unwrapAuthenticatedFrame(raw []byte) (message.MysticetiMessage, bool) {
	env, err := message.DeserializeMessageWithSignature(raw)
	if err != nil {
		return message.MysticetiMessage{}, false
	}
	m, err := message.DeserializeMysticetiMessage(env.Msg)
	if err != nil {
		return message.MysticetiMessage{}, false
	}
	if m.Source < 0 || int(m.Source) >= e.n {
		return message.MysticetiMessage{}, false
	}
	if e.crypto == nil || !e.crypto.VerifyMAC(m.Source, env.Msg, env.Sig) {
		return message.MysticetiMessage{}, false
	}
	return m, true
}

// HandleDataMsg processes MYSTICETI_BLOCK and MYSTICETI_SYNC_RESP frames arriving on dataProto (ECRBC lane).
func (e *Engine) HandleDataMsg(raw []byte) {
	m, ok := e.unwrapAuthenticatedFrame(raw)
	if !ok {
		return
	}
	switch m.Mtype {
	case message.MYSTICETI_BLOCK:
		hash, valid := e.verifyWireBlockBasic(&m.Block)
		if !valid {
			return
		}
		_ = e.ingestVerifiedWireBlock(m.Block, hash, m.Source)
	case message.MYSTICETI_SYNC_RESP:
		if len(m.Blocks) == 0 {
			return
		}
		// Sort received sync blocks by ascending round so ancestors are inserted before descendants.
		blocks := m.Blocks
		sort.Slice(blocks, func(i, j int) bool {
			return blocks[i].Round < blocks[j].Round
		})
		for i := range blocks {
			hash, valid := e.verifyWireBlockBasic(&blocks[i])
			if !valid {
				continue
			}
			_ = e.ingestVerifiedWireBlock(blocks[i], hash, m.Source)
		}
	}
}

// HandleCtrlMsg processes MYSTICETI_SYNC_REQ frames arriving on ctrlProto (MVBA lane).
func (e *Engine) HandleCtrlMsg(raw []byte) {
	m, ok := e.unwrapAuthenticatedFrame(raw)
	if !ok || m.Mtype != message.MYSTICETI_SYNC_REQ {
		return
	}
	if m.Source == e.selfID || len(m.MissingHashes) == 0 {
		return
	}

	var found []message.MysticetiWireBlock
	e.mu.Lock()
	for _, h := range m.MissingHashes {
		blk := e.blocksByHash[h]
		if blk == nil || blk.PayloadPruned {
			continue
		}
		var cpPayload []byte
		if len(blk.Payload) > 0 {
			cpPayload = make([]byte, len(blk.Payload))
			copy(cpPayload, blk.Payload)
		}
		cpParents := make([][32]byte, len(blk.ParentHashes))
		copy(cpParents, blk.ParentHashes)
		cpSig := make([]byte, len(blk.Sig))
		copy(cpSig, blk.Sig)
		found = append(found, message.MysticetiWireBlock{
			Author:  blk.Author,
			Round:   blk.Round,
			Parents: cpParents,
			Payload: cpPayload,
			Sig:     cpSig,
		})
	}
	e.mu.Unlock()

	if len(found) == 0 || e.transport == nil {
		return
	}
	resp := message.MysticetiMessage{
		Mtype:  message.MYSTICETI_SYNC_RESP,
		Source: e.selfID,
		Blocks: found,
	}
	if rawResp, err := resp.Serialize(); err == nil {
		e.transport.SendTo(m.Source, e.dataProto, rawResp)
	}
}

// RetryPendingSync requests any unresolved root missing hashes that have exceeded minAgeMs via single-peer unicast
// (never broadcasting SYNC_REQ to all n peers, preventing O(n) duplicate multi-MB SYNC_RESP amplification on WAN).
func (e *Engine) RetryPendingSync(minAgeMs int64, minRetryGapMs int64) {
	type syncTarget struct {
		peer   int64
		hashes [][32]byte
	}
	var targets []syncTarget

	now := utils.MakeTimestamp()
	e.mu.Lock()
	if len(e.orphans) == 0 {
		e.mu.Unlock()
		return
	}
	byPeer := make(map[int64][][32]byte)
	const maxHashesPerTick = 8
	totalQueued := 0

	for missingHash, childHashes := range e.dependents {
		if totalQueued >= maxHashesPerTick {
			break
		}
		if len(childHashes) == 0 {
			continue
		}
		if _, inDAG := e.blocksByHash[missingHash]; inDAG {
			continue
		}
		if _, inOrphans := e.orphans[missingHash]; inOrphans {
			continue // Wait for deeper root ancestor first
		}
		firstSeen := e.missingFirstSeenMs[missingHash]
		if firstSeen > 0 && now-firstSeen < minAgeMs {
			continue // Still likely in flight on its author's direct TCP stream
		}
		lastReq := e.missingLastReqMs[missingHash]
		if lastReq > 0 && now-lastReq < minRetryGapMs {
			continue
		}

		tries := e.syncRetryCount[missingHash]
		e.syncRetryCount[missingHash] = tries + 1
		e.missingLastReqMs[missingHash] = now

		basePeer := int64(-1)
		for _, ch := range childHashes {
			if orph := e.orphans[ch]; orph != nil && orph.fromPeer >= 0 && int(orph.fromPeer) < e.n && orph.fromPeer != e.selfID {
				basePeer = orph.fromPeer
				break
			}
		}
		if basePeer < 0 {
			basePeer = (e.selfID + 1) % int64(e.n)
		}
		// Rotate across single peers on subsequent retries without ever broadcasting to all n nodes.
		targetPeer := (basePeer + int64(tries)) % int64(e.n)
		if targetPeer == e.selfID {
			targetPeer = (targetPeer + 1) % int64(e.n)
		}
		if targetPeer != e.selfID {
			byPeer[targetPeer] = append(byPeer[targetPeer], missingHash)
			totalQueued++
		}
	}
	e.mu.Unlock()

	for peer, hs := range byPeer {
		targets = append(targets, syncTarget{peer: peer, hashes: hs})
	}

	if e.transport == nil {
		return
	}
	for _, tgt := range targets {
		req := message.MysticetiMessage{
			Mtype:         message.MYSTICETI_SYNC_REQ,
			Source:        e.selfID,
			MissingHashes: tgt.hashes,
		}
		rawReq, err := req.Serialize()
		if err != nil {
			continue
		}
		e.transport.SendTo(tgt.peer, e.ctrlProto, rawReq)
	}
}

// verifyWireBlockBasic performs lock-free structural bounds checking, SHA-256 digest calculation,
// and Bulletin-PKI ECDSA signature verification outside e.mu so multi-core workers run in parallel.
func (e *Engine) verifyWireBlockBasic(wb *message.MysticetiWireBlock) ([32]byte, bool) {
	if wb == nil || wb.Author < 0 || int(wb.Author) >= e.n || wb.Round < 1 {
		return [32]byte{}, false
	}
	if wb.Round == 1 {
		if len(wb.Parents) != 0 {
			return [32]byte{}, false
		}
	} else {
		if len(wb.Parents) < e.q.QuorumSize() || len(wb.Parents) > 4*e.n {
			return [32]byte{}, false
		}
		seen := make(map[[32]byte]struct{}, len(wb.Parents))
		for _, ph := range wb.Parents {
			if _, dup := seen[ph]; dup {
				return [32]byte{}, false
			}
			seen[ph] = struct{}{}
		}
	}
	if e.crypto == nil || e.crypto.ECDSA() == nil {
		return [32]byte{}, false
	}
	hash := wb.ComputeHash()
	if !e.crypto.ECDSA().Verify(wb.Author, FormatBlockSigPayload(wb.Author, wb.Round, hash), wb.Sig) {
		return [32]byte{}, false
	}
	return hash, true
}

// ingestVerifiedWireBlock inserts an ECDSA-verified block (or buffers it if causal ancestors are missing),
// activates any newly unblocked orphan descendants, runs Mysticeti-C TryDecide, and dispatches commits.
func (e *Engine) ingestVerifiedWireBlock(wb message.MysticetiWireBlock, hash [32]byte, fromPeer int64) error {
	shouldDrainCommits := false
	insertedAny := false

	e.mu.Lock()
	if wb.Round < e.minStubRound {
		e.mu.Unlock()
		return nil
	}
	if _, exists := e.blocksByHash[hash]; exists {
		e.mu.Unlock()
		return nil
	}
	if _, exists := e.orphans[hash]; exists {
		e.mu.Unlock()
		return nil
	}

	// Count missing causal parents.
	var missing [][32]byte
	for _, ph := range wb.Parents {
		if _, ok := e.blocksByHash[ph]; !ok {
			missing = append(missing, ph)
		}
	}

	if len(missing) > 0 {
		now := utils.MakeTimestamp()
		peerHint := fromPeer
		if peerHint < 0 || int(peerHint) >= e.n || peerHint == e.selfID {
			peerHint = wb.Author
		}
		e.orphans[hash] = &orphanEntry{
			wire:         wb,
			hash:         hash,
			fromPeer:     peerHint,
			missingCount: len(missing),
		}
		for _, ph := range missing {
			e.dependents[ph] = append(e.dependents[ph], hash)
			if _, seen := e.missingFirstSeenMs[ph]; !seen {
				e.missingFirstSeenMs[ph] = now
			}
		}
		e.mu.Unlock()
		return nil
	}

	// All parents are present: validate parent invariants and recursively activate ready orphan children.
	type readyItem struct {
		wire message.MysticetiWireBlock
		hash [32]byte
	}
	queue := []readyItem{{wire: wb, hash: hash}}
	firstErr := error(nil)

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]

		if _, already := e.blocksByHash[curr.hash]; already {
			continue
		}
		blk, err := e.buildAndValidateBlockLocked(&curr.wire, curr.hash)
		if err != nil {
			if curr.hash == hash {
				firstErr = err
			}
			e.evictInvalidSubtreeLocked(curr.hash)
			continue
		}

		e.insertBlockLocked(blk)
		insertedAny = true

		// Wake any orphan children waiting on curr.hash.
		delete(e.missingFirstSeenMs, curr.hash)
		delete(e.missingLastReqMs, curr.hash)
		delete(e.syncRetryCount, curr.hash)
		if waitingChildren, ok := e.dependents[curr.hash]; ok {
			delete(e.dependents, curr.hash)
			for _, childHash := range waitingChildren {
				orph := e.orphans[childHash]
				if orph == nil {
					continue
				}
				orph.missingCount--
				if orph.missingCount <= 0 {
					delete(e.orphans, childHash)
					queue = append(queue, readyItem{wire: orph.wire, hash: orph.hash})
				}
			}
		}
	}

	if insertedAny {
		commits := e.advanceDecisionsLocked()
		if len(commits) > 0 {
			e.pendingCommits = append(e.pendingCommits, commits...)
			if !e.commitDraining {
				e.commitDraining = true
				shouldDrainCommits = true
			}
		}
	}
	e.mu.Unlock()

	if firstErr != nil {
		return firstErr
	}

	if insertedAny {
		e.signalNotify()
	}
	if shouldDrainCommits {
		e.drainCommits()
	}
	return nil
}

// drainCommits delivers RoundCommit events strictly in ascending round order without holding e.mu,
// and runs two-tier payload/header GC only after each batch of commits has been consumed by onCommit.
func (e *Engine) drainCommits() {
	for {
		e.mu.Lock()
		if len(e.pendingCommits) == 0 {
			e.commitDraining = false
			e.mu.Unlock()
			break
		}
		batch := e.pendingCommits
		e.pendingCommits = nil
		handler := e.onCommit
		e.mu.Unlock()

		if handler != nil {
			for i := range batch {
				handler(batch[i])
			}
		}

		e.mu.Lock()
		e.pruneOldRoundsLocked()
		if len(e.pendingCommits) == 0 {
			e.commitDraining = false
			e.mu.Unlock()
			break
		}
		e.mu.Unlock()
	}
	e.signalNotify()
}

// buildAndValidateBlockLocked enforces Mysticeti §II-C DAG structural validity once all parents exist in blocksByHash.
func (e *Engine) buildAndValidateBlockLocked(wb *message.MysticetiWireBlock, hash [32]byte) (*Block, error) {
	var parents []*Block
	if wb.Round > 1 {
		parents = make([]*Block, len(wb.Parents))
		seenParentSlot := make(map[slotKey]struct{}, len(wb.Parents))
		prevRoundCount := 0

		for i, ph := range wb.Parents {
			p := e.blocksByHash[ph]
			if p == nil {
				return nil, fmt.Errorf("missing parent %x for block (%d, r=%d)", ph[:4], wb.Author, wb.Round)
			}
			if p.Round >= wb.Round {
				return nil, fmt.Errorf("non-causal parent round %d >= block round %d", p.Round, wb.Round)
			}
			// Forbid multiple equivocating blocks from the same (Author, Round) in a single block's parent list.
			sk := slotKey{author: p.Author, round: p.Round}
			if _, dup := seenParentSlot[sk]; dup {
				return nil, fmt.Errorf("duplicate parent slot (%d, r=%d) in block (%d, r=%d)", p.Author, p.Round, wb.Author, wb.Round)
			}
			seenParentSlot[sk] = struct{}{}

			if i == 0 && p.Author != wb.Author {
				return nil, fmt.Errorf("first parent of block (%d, r=%d) has author %d != %d", wb.Author, wb.Round, p.Author, wb.Author)
			}
			if p.Round == wb.Round-1 {
				prevRoundCount++
			}
			parents[i] = p
		}

		if prevRoundCount < e.q.QuorumSize() {
			return nil, fmt.Errorf("block (%d, r=%d) has only %d parents from round %d (need %d)",
				wb.Author, wb.Round, prevRoundCount, wb.Round-1, e.q.QuorumSize())
		}
	}

	cpParents := make([][32]byte, len(wb.Parents))
	copy(cpParents, wb.Parents)

	return &Block{
		Hash:         hash,
		Author:       wb.Author,
		Round:        wb.Round,
		Parents:      parents,
		ParentHashes: cpParents,
		Payload:      wb.Payload,
		Sig:          wb.Sig,
		HasPayload:   len(wb.Payload) > 0,
	}, nil
}

func (e *Engine) evictInvalidSubtreeLocked(badHash [32]byte) {
	stack := [][32]byte{badHash}
	for len(stack) > 0 {
		curr := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		delete(e.orphans, curr)
		delete(e.missingFirstSeenMs, curr)
		delete(e.missingLastReqMs, curr)
		delete(e.syncRetryCount, curr)
		if children, ok := e.dependents[curr]; ok {
			delete(e.dependents, curr)
			stack = append(stack, children...)
		}
	}
}

func (e *Engine) insertBlockLocked(blk *Block) {
	now := utils.MakeTimestamp()
	e.blocksByHash[blk.Hash] = blk
	e.rounds[blk.Round] = append(e.rounds[blk.Round], blk)
	if e.authorsAtRound[blk.Round] == nil {
		e.authorsAtRound[blk.Round] = make(map[int64][]*Block, e.n)
	}
	e.authorsAtRound[blk.Round][blk.Author] = append(e.authorsAtRound[blk.Round][blk.Author], blk)

	if blk.Author == e.selfID && e.ownByRound[blk.Round] == nil {
		e.ownByRound[blk.Round] = blk
	}
	if blk.HasPayload && !blk.Delivered {
		e.uncommittedPayloadBlocks++
	}
	if int64(len(blk.Payload)) > e.maxBlockBytes {
		e.maxBlockBytes = int64(len(blk.Payload))
	}
	if blk.Round > e.highestRound {
		e.highestRound = blk.Round
	}

	if _, seen := e.roundFirstSeenMs[blk.Round]; !seen {
		e.roundFirstSeenMs[blk.Round] = now
	}
	if _, done := e.roundQuorumDurMs[blk.Round]; !done {
		if len(e.authorsAtRound[blk.Round]) >= e.q.QuorumSize() {
			dur := now - e.roundFirstSeenMs[blk.Round]
			if dur < 0 {
				dur = 0
			}
			e.roundQuorumDurMs[blk.Round] = dur
		}
	}
}

// pruneOldRoundsLocked applies byte-budgeted two-tier GC:
//  1. Retains up to ~4.5 GiB of delivered block Payloads (clamped to [14, 256] rounds behind committedRound)
//     so lagging cross-continent peers can always fetch ancestors via SYNC_RESP, and NEVER frees !b.Delivered payloads.
//  2. Removes lightweight DAG vertex headers older than committedRound - keepCommittedHeaderRounds.
func (e *Engine) pruneOldRoundsLocked() {
	keepPayloads := maxCommittedPayloadRounds
	if e.maxBlockBytes > 0 && e.n > 0 {
		perRoundBytes := int64(e.n) * e.maxBlockBytes
		if perRoundBytes > 0 {
			dyn := int(maxPayloadRetentionBytes / perRoundBytes)
			if dyn < minCommittedPayloadRounds {
				dyn = minCommittedPayloadRounds
			}
			if dyn < keepPayloads {
				keepPayloads = dyn
			}
		}
	}
	targetPayloadFloor := e.committedRound - keepPayloads
	if targetPayloadFloor > e.minPayloadRound {
		allPrunedUpTo := e.minPayloadRound
		for r := e.minPayloadRound; r < targetPayloadFloor; r++ {
			hasUndelivered := false
			for _, b := range e.rounds[r] {
				if !b.Delivered {
					hasUndelivered = true
					continue
				}
				b.Payload = nil
				b.PayloadPruned = true
				b.supportCache = nil
				b.linkCache = nil
			}
			if !hasUndelivered && allPrunedUpTo == r {
				allPrunedUpTo = r + 1
			}
		}
		e.minPayloadRound = allPrunedUpTo
	}

	targetHeaderFloor := e.committedRound - keepCommittedHeaderRounds
	if targetHeaderFloor > e.minHeaderRound {
		for r := e.minHeaderRound; r < targetHeaderFloor; r++ {
			for _, b := range e.rounds[r] {
				if !b.Delivered {
					// Retain uncommitted blocks intact in blocksByHash (with Payload & Parents preserved)
					// without pinning minHeaderRound or falsifying uncommittedPayloadBlocks.
					continue
				}
				// Compact delivered block into a lightweight header stub in blocksByHash so late/reconnecting
				// chains across >256 rounds can still validate causal parent (Author, Round) links.
				b.Payload = nil
				b.PayloadPruned = true
				b.Parents = nil
				b.ParentHashes = nil
				b.Sig = nil
				b.supportCache = nil
				b.linkCache = nil
				delete(e.referencedBySelf, b.Hash)
				e.stubHashesByRound[r] = append(e.stubHashesByRound[r], b.Hash)
			}
			delete(e.rounds, r)
			delete(e.authorsAtRound, r)
			delete(e.ownByRound, r)
			delete(e.roundFirstSeenMs, r)
			delete(e.roundQuorumDurMs, r)
		}
		for _, b := range e.rounds[targetHeaderFloor] {
			if b.Delivered {
				b.Parents = nil
				b.supportCache = nil
				b.linkCache = nil
			}
		}
		e.minHeaderRound = targetHeaderFloor
	}

	targetStubFloor := e.committedRound - maxCommittedStubRounds
	if targetStubFloor > e.minHeaderRound {
		targetStubFloor = e.minHeaderRound
	}
	if targetStubFloor > e.minStubRound {
		for r := e.minStubRound; r < targetStubFloor; r++ {
			for _, h := range e.stubHashesByRound[r] {
				if blk := e.blocksByHash[h]; blk != nil && blk.Delivered {
					delete(e.blocksByHash, h)
				}
			}
			delete(e.stubHashesByRound, r)
		}
		for h, orph := range e.orphans {
			if orph.wire.Round < targetStubFloor {
				e.evictInvalidSubtreeLocked(h)
			}
		}
		e.minStubRound = targetStubFloor
	}
}
