package mysticeti

import (
	"bytes"
	"bftlib/src/utils"
	"sort"
)

// DecisionKind represents the three slot decision outcomes in Mysticeti-C (⊥, Skip(w), Commit(b)).
type DecisionKind uint8

const (
	StatusUndecided DecisionKind = iota
	StatusSkip
	StatusCommit
)

// SlotDecision holds the Mysticeti-C decision status of one proposer slot (Round, Offset).
type SlotDecision struct {
	Kind   DecisionKind
	Round  int
	Offset int
	Wave   int
	Block  *Block
}

// DirectDecider implements Algorithm 2 (Section III-D, p. 7) for a fixed (waveLength, roundOffset, proposerOffset).
type DirectDecider struct {
	engine         *Engine
	waveLength     int
	roundOffset    int
	proposerOffset int
}

func (c *DirectDecider) WaveNumber(r int) int {
	return (r - c.roundOffset) / c.waveLength
}

func (c *DirectDecider) ProposerRound(w int) int {
	return w*c.waveLength + c.roundOffset
}

func (c *DirectDecider) DecisionRound(w int) int {
	return w*c.waveLength + c.waveLength - 1 + c.roundOffset
}

func (c *DirectDecider) GetPredefinedProposer(w int) int64 {
	rProposer := c.ProposerRound(w)
	return PredefinedProposer(rProposer, c.proposerOffset, c.engine.n)
}

func (c *DirectDecider) GetProposerBlocks(w int) []*Block {
	rProposer := c.ProposerRound(w)
	id := c.GetPredefinedProposer(w)
	byAuthor := c.engine.authorsAtRound[rProposer]
	if len(byAuthor) == 0 {
		return nil
	}
	return byAuthor[id]
}

// SkippedProposer implements Algorithm 1 lines 27-32 with §II-C equivocation safety:
// returns true iff at least 2f+1 distinct validators in r_proposer+1 published blocks that do NOT support
// the candidate proposal (for every known or unseen proposal of (id, r_proposer)).
func (c *DirectDecider) SkippedProposer(w int) bool {
	q := c.engine.q.QuorumSize()
	rProposer := c.ProposerRound(w)
	id := c.GetPredefinedProposer(w)
	votingByAuthor := c.engine.authorsAtRound[rProposer+1]
	if len(votingByAuthor) < q {
		return false
	}

	proposals := c.GetProposerBlocks(w)
	if len(proposals) == 0 {
		// Because blocks enter DAG[rProposer+1] only after all causal ancestors exist in DAG,
		// no block currently in votingByAuthor can support any unseen (id, rProposer) block.
		return true
	}

	for _, cand := range proposals {
		nonSupportAuthors := 0
		for _, voterBlocks := range votingByAuthor {
			hasNonSupport := false
			for _, vb := range voterBlocks {
				sup := supportedBlock(vb, id, rProposer)
				if sup == nil || sup.Hash != cand.Hash {
					hasNonSupport = true
					break
				}
			}
			if hasNonSupport {
				nonSupportAuthors++
				if nonSupportAuthors >= q {
					break
				}
			}
		}
		if nonSupportAuthors < q {
			return false
		}
	}
	return true
}

// SupportedProposer implements Algorithm 1 lines 33-38:
// returns b_proposer if >= 2f+1 distinct validators in DecisionRound(w) hold a certificate IsCert(b', b_proposer).
func (c *DirectDecider) SupportedProposer(w int) *Block {
	q := c.engine.q.QuorumSize()
	proposals := c.GetProposerBlocks(w)
	if len(proposals) == 0 {
		return nil
	}
	decisionByAuthor := c.engine.authorsAtRound[c.DecisionRound(w)]
	if len(decisionByAuthor) < q {
		return nil
	}

	for _, cand := range proposals {
		certAuthors := 0
		for _, decBlocks := range decisionByAuthor {
			for _, db := range decBlocks {
				if isCert(db, cand, q) {
					certAuthors++
					break
				}
			}
			if certAuthors >= q {
				return cand
			}
		}
	}
	return nil
}

// CertifiedLink implements Algorithm 1 lines 39-42:
// returns the unique (by Lemma 5) proposer block b_proposer of wave w if some block b in DecisionRound(w)
// satisfies IsCert(b, b_proposer) && Link(b, bAnchor).
func (c *DirectDecider) CertifiedLink(bAnchor *Block, w int) *Block {
	if bAnchor == nil {
		return nil
	}
	q := c.engine.q.QuorumSize()
	proposals := c.GetProposerBlocks(w)
	if len(proposals) == 0 {
		return nil
	}
	decisionBlocks := c.engine.rounds[c.DecisionRound(w)]
	if len(decisionBlocks) == 0 {
		return nil
	}

	for _, cand := range proposals {
		for _, db := range decisionBlocks {
			if db.Round > bAnchor.Round {
				continue
			}
			if isCert(db, cand, q) && hasCausalLink(db, bAnchor) {
				return cand
			}
		}
	}
	return nil
}

// TryDirectDecide implements Algorithm 2 lines 4-8.
func (c *DirectDecider) TryDirectDecide(w int) SlotDecision {
	r := c.ProposerRound(w)
	if c.SkippedProposer(w) {
		return SlotDecision{
			Kind:   StatusSkip,
			Round:  r,
			Offset: c.proposerOffset,
			Wave:   w,
		}
	}
	if bProp := c.SupportedProposer(w); bProp != nil {
		return SlotDecision{
			Kind:   StatusCommit,
			Round:  r,
			Offset: c.proposerOffset,
			Wave:   w,
			Block:  bProp,
		}
	}
	return SlotDecision{
		Kind:   StatusUndecided,
		Round:  r,
		Offset: c.proposerOffset,
		Wave:   w,
	}
}

// supportedBlock implements Algorithm 1 lines 15-21 with per-block memoization:
// ordered DFS along b.Parents returning the first encountered block with (Author == author, Round == round).
func supportedBlock(b *Block, author int64, round int) *Block {
	if b == nil || round >= b.Round {
		return nil
	}
	sk := slotKey{author: author, round: round}
	if b.supportCache != nil {
		if ent, ok := b.supportCache[sk]; ok && ent.known {
			return ent.block
		}
	}

	var res *Block
	for _, p := range b.Parents {
		if p.Author == author && p.Round == round {
			res = p
			break
		}
		if sub := supportedBlock(p, author, round); sub != nil {
			res = sub
			break
		}
	}

	if b.supportCache == nil {
		b.supportCache = make(map[slotKey]supportEntry, 4)
	}
	b.supportCache[sk] = supportEntry{known: true, block: res}
	return res
}

// isVote implements Algorithm 1 lines 14, 22-23.
func isVote(bVote *Block, bProposer *Block) bool {
	if bVote == nil || bProposer == nil {
		return false
	}
	sup := supportedBlock(bVote, bProposer.Author, bProposer.Round)
	return sup != nil && sup.Hash == bProposer.Hash
}

// isCert implements Algorithm 1 lines 24-26, counting distinct voting parent validators.
func isCert(bCert *Block, bProposer *Block, quorumSize int) bool {
	if bCert == nil || bProposer == nil || len(bCert.Parents) < quorumSize {
		return false
	}
	voters := make(map[int64]struct{}, len(bCert.Parents))
	for _, p := range bCert.Parents {
		if _, dup := voters[p.Author]; dup {
			continue
		}
		if isVote(p, bProposer) {
			voters[p.Author] = struct{}{}
			if len(voters) >= quorumSize {
				return true
			}
		}
	}
	return false
}

// hasCausalLink implements Link(b_old, b_new) (Algorithm 1 lines 12-13) with per-block memoization.
func hasCausalLink(bOld *Block, bNew *Block) bool {
	if bOld == nil || bNew == nil {
		return false
	}
	if bOld.Hash == bNew.Hash {
		return true
	}
	if bOld.Round >= bNew.Round {
		return false
	}
	if bNew.linkCache != nil {
		if res, ok := bNew.linkCache[bOld.Hash]; ok {
			return res
		}
	}

	res := false
	for _, p := range bNew.Parents {
		if p.Round < bOld.Round {
			continue
		}
		if hasCausalLink(bOld, p) {
			res = true
			break
		}
	}

	if bNew.linkCache == nil {
		bNew.linkCache = make(map[[32]byte]bool, 4)
	}
	bNew.linkCache[bOld.Hash] = res
	return res
}

// tryIndirectDecide implements Algorithm 3 lines 21-32.
func (e *Engine) tryIndirectDecide(c *DirectDecider, w int, laterSequence []SlotDecision) SlotDecision {
	rProposer := c.ProposerRound(w)
	rDecision := c.DecisionRound(w)

	for i := range laterSequence {
		a := &laterSequence[i]
		if a.Round <= rDecision {
			continue
		}
		if a.Kind == StatusUndecided {
			return SlotDecision{
				Kind:   StatusUndecided,
				Round:  rProposer,
				Offset: c.proposerOffset,
				Wave:   w,
			}
		}
		if a.Kind == StatusCommit {
			if bProp := c.CertifiedLink(a.Block, w); bProp != nil {
				return SlotDecision{
					Kind:   StatusCommit,
					Round:  rProposer,
					Offset: c.proposerOffset,
					Wave:   w,
					Block:  bProp,
				}
			}
			return SlotDecision{
				Kind:   StatusSkip,
				Round:  rProposer,
				Offset: c.proposerOffset,
				Wave:   w,
			}
		}
	}
	return SlotDecision{
		Kind:   StatusUndecided,
		Round:  rProposer,
		Offset: c.proposerOffset,
		Wave:   w,
	}
}

// TryDecide implements Algorithm 3 lines 4-20, returning the contiguous prefix of decided slots after rCommitted.
func (e *Engine) tryDecideLocked(rCommitted int, rHighest int) []SlotDecision {
	if rHighest <= rCommitted {
		return nil
	}
	numRounds := rHighest - rCommitted
	totalSlots := numRounds * e.numOfProposers
	sequence := make([]SlotDecision, totalSlots)

	for r := rHighest; r >= rCommitted+1; r-- {
		i := r % e.waveLength
		for l := e.numOfProposers - 1; l >= 0; l-- {
			pos := (r-(rCommitted+1))*e.numOfProposers + l
			c := DirectDecider{
				engine:         e,
				waveLength:     e.waveLength,
				roundOffset:    i,
				proposerOffset: l,
			}
			w := c.WaveNumber(r)
			if c.ProposerRound(w) != r {
				continue
			}
			status := c.TryDirectDecide(w)
			if status.Kind == StatusUndecided {
				status = e.tryIndirectDecide(&c, w, sequence[pos+1:])
			}
			sequence[pos] = status
		}
	}

	end := 0
	for end < len(sequence) {
		if sequence[end].Kind == StatusUndecided {
			break
		}
		end++
	}
	return sequence[:end]
}

// advanceDecisionsLocked runs Mysticeti-C TryDecide, linearizes newly committed anchors' causal histories,
// and emits deterministic RoundCommit records whenever all proposer slots of a round finish deciding.
func (e *Engine) advanceDecisionsLocked() []RoundCommit {
	// DecisionRound(rCommitted+1) = rCommitted + 1 + waveLength - 1 = rCommitted + waveLength.
	if e.highestRound < e.committedRound+e.waveLength {
		return nil
	}

	t0 := utils.MakeTimestamp()
	decided := e.tryDecideLocked(e.committedRound, e.highestRound)
	if len(decided) <= e.nextSlotInRound {
		return nil
	}

	var out []RoundCommit
	for idx := e.nextSlotInRound; idx < len(decided); idx++ {
		sd := decided[idx]
		if sd.Kind == StatusCommit && sd.Block != nil {
			e.pendingRoundAnchors = append(e.pendingRoundAnchors, sd.Block)
			ordered := e.collectAndMarkCausalHistoryLocked(sd.Block)
			e.pendingRoundOrdered = append(e.pendingRoundOrdered, ordered...)
		} else {
			e.pendingRoundAnchors = append(e.pendingRoundAnchors, nil)
		}

		e.nextSlotInRound++
		if e.nextSlotInRound == e.numOfProposers {
			e.committedRound++
			e.nextSlotInRound = 0

			now := utils.MakeTimestamp()
			decideDur := now - t0
			if decideDur < 0 {
				decideDur = 0
			}
			t0 = now

			highestCopy := make([]int, len(e.highestCommittedByAuthor))
			copy(highestCopy, e.highestCommittedByAuthor)

			dissemDur := e.roundQuorumDurMs[e.committedRound]
			delete(e.roundQuorumDurMs, e.committedRound)
			delete(e.roundFirstSeenMs, e.committedRound)

			out = append(out, RoundCommit{
				Round:            e.committedRound,
				ProposerAnchors:  e.pendingRoundAnchors,
				OrderedBlocks:    e.pendingRoundOrdered,
				HighestByReplica: highestCopy,
				DecideDurMs:      decideDur,
				RoundDissemDurMs: dissemDur,
			})

			e.pendingRoundAnchors = make([]*Block, 0, e.numOfProposers)
			e.pendingRoundOrdered = nil
		}
	}

	return out
}

// collectAndMarkCausalHistoryLocked collects all uncommitted blocks in anchor's causal subgraph
// and linearizes them in deterministic topological order (Round ASC, Author ASC, Hash ASC).
func (e *Engine) collectAndMarkCausalHistoryLocked(anchor *Block) []*Block {
	if anchor == nil || anchor.Delivered {
		return nil
	}

	visited := make(map[[32]byte]struct{}, 16)
	var collected []*Block
	stack := []*Block{anchor}
	visited[anchor.Hash] = struct{}{}

	for len(stack) > 0 {
		curr := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if curr.Delivered {
			// By transitivity of causal ancestry, all ancestors of an already-delivered block were already delivered.
			continue
		}
		collected = append(collected, curr)
		for _, p := range curr.Parents {
			if p == nil || p.Delivered {
				continue
			}
			if _, seen := visited[p.Hash]; !seen {
				visited[p.Hash] = struct{}{}
				stack = append(stack, p)
			}
		}
	}

	sort.Slice(collected, func(i, j int) bool {
		if collected[i].Round != collected[j].Round {
			return collected[i].Round < collected[j].Round
		}
		if collected[i].Author != collected[j].Author {
			return collected[i].Author < collected[j].Author
		}
		return bytes.Compare(collected[i].Hash[:], collected[j].Hash[:]) < 0
	})

	for _, blk := range collected {
		blk.Delivered = true
		if blk.HasPayload && e.uncommittedPayloadBlocks > 0 {
			e.uncommittedPayloadBlocks--
		}
		if int(blk.Author) >= 0 && int(blk.Author) < len(e.highestCommittedByAuthor) {
			if blk.Round > e.highestCommittedByAuthor[blk.Author] {
				e.highestCommittedByAuthor[blk.Author] = blk.Round
			}
		}
	}
	return collected
}
