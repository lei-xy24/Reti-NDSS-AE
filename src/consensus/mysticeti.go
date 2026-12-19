package consensus

import (
	"fmt"
	"log"
	"bftlib/src/dag/mysticeti"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/utils"
	"strings"
	"sync"
	"time"
)

const (
	mysticetiLocalLeaderWait = 15 * time.Millisecond
	mysticetiWANLeaderWait   = 250 * time.Millisecond
	mysticetiLocalSyncRetry  = 30 * time.Millisecond
	mysticetiWANSyncRetry    = 500 * time.Millisecond
)

func (r *Replica) isLoopbackCluster() bool {
	if r.cfg == nil || len(r.cfg.Replicas) == 0 {
		return true
	}
	for _, rep := range r.cfg.Replicas {
		h := strings.TrimSpace(rep.Host)
		if h != "" && h != "127.0.0.1" && h != "localhost" && h != "::1" {
			return false
		}
	}
	return true
}

func (r *Replica) mysticetiLeaderWaitTimeout() time.Duration {
	if r.isLoopbackCluster() {
		return mysticetiLocalLeaderWait
	}
	return mysticetiWANLeaderWait
}

func (r *Replica) mysticetiSyncRetryInterval() time.Duration {
	if r.isLoopbackCluster() {
		return mysticetiLocalSyncRetry
	}
	return mysticetiWANSyncRetry
}

func (r *Replica) maxMysticetiTxLead() int {
	if r.n >= 100 {
		return 6
	}
	lead := 12
	if r.cfg != nil && 4*r.cfg.NGPipelineDepth > lead {
		lead = 4 * r.cfg.NGPipelineDepth
	}
	return lead
}

// waitMysticetiPrevRoundReady blocks until DAG[prevRound] reaches >= 2f+1 distinct validators (including self),
// and applies the partial-synchrony proposer wait window (§II-C, §VII-A, §VIII) before advancing to prevRound+1.
func (r *Replica) waitMysticetiPrevRoundReady(prevRound int, leaderWait time.Duration) bool {
	if prevRound <= 0 {
		return true
	}
	isLocal := r.isLoopbackCluster()

	// Phase 1: wait for own previous block + 2f+1 distinct validators at prevRound.
	for {
		if r.ctx.Err() != nil {
			return false
		}
		_, _, _, ownPrevReady, quorumReady, primaryPresent, allProposersPresent, prevQuorumDurMs := r.mysticeti.RoundStatus(prevRound)
		if ownPrevReady && quorumReady {
			prevPrimarySupported := r.mysticeti.PrevPrimarySupported(prevRound)
			if (allProposersPresent && prevPrimarySupported) || leaderWait <= 0 {
				return true
			}
			// Phase 2: partial-synchrony wait for round-(prevRound) proposers and round-(prevRound-1) primary support quorum (§II-C, §VIII).
			waitDur := leaderWait
			if !isLocal && prevQuorumDurMs > 0 {
				scaled := time.Duration(prevQuorumDurMs/4) * time.Millisecond
				if scaled > 400*time.Millisecond {
					scaled = 400 * time.Millisecond
				}
				if scaled > waitDur {
					waitDur = scaled
				}
			}
			if primaryPresent && prevPrimarySupported {
				waitDur = waitDur / 2
			}
			timer := time.NewTimer(waitDur)
			defer timer.Stop()

			for {
				select {
				case <-r.ctx.Done():
					return false
				case <-timer.C:
					return true
				case <-r.mysticeti.NotifyChan():
					_, _, _, _, _, _, allHere, _ := r.mysticeti.RoundStatus(prevRound)
					if allHere && r.mysticeti.PrevPrimarySupported(prevRound) {
						return true
					}
				}
			}
		}

		select {
		case <-r.ctx.Done():
			return false
		case <-r.mysticeti.NotifyChan():
		}
	}
}

// waitNextMysticetiWork pops a client batch when within the tx pipeline window, or emits an empty voting block
// whenever uncommitted payload blocks remain in the DAG (or peers have already advanced to round).
func (r *Replica) waitNextMysticetiWork(round int) ([][]byte, int, bool, bool) {
	maxTxLead := r.maxMysticetiTxLead()
	for {
		if r.ctx.Err() != nil {
			return nil, 0, false, false
		}
		committedRound, highestRound, uncommittedPayloads, _, _, _, _, _ := r.mysticeti.RoundStatus(0)
		canAttachTx := (round - committedRound) <= maxTxLead
		if canAttachTx {
			if batch, reqSize, hasTx := r.queue.TryPopBatch(); hasTx {
				return batch, reqSize, true, true
			}
		}
		if uncommittedPayloads > 0 || highestRound >= round || (!canAttachTx && r.queue.Len() > 0) {
			return nil, 0, false, true
		}

		select {
		case <-r.queue.NotifyChan():
		case <-r.mysticeti.NotifyChan():
		case <-r.ctx.Done():
			return nil, 0, false, false
		}
	}
}

// runMysticetiLoop drives uncertified DAG round progression and periodic missing-ancestor sync retries.
func (r *Replica) runMysticetiLoop() {
	defer close(r.ngBroadcasterDone)
	defer close(r.loopDone)

	leaderWait := r.mysticetiLeaderWaitTimeout()
	syncInterval := r.mysticetiSyncRetryInterval()
	minSyncAgeMs := int64(1200)
	minSyncGapMs := int64(1200)
	if r.isLoopbackCluster() {
		minSyncAgeMs = 20
		minSyncGapMs = 25
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(syncInterval)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				r.mysticeti.RetryPendingSync(minSyncAgeMs, minSyncGapMs)
			}
		}
	}()
	defer wg.Wait()

	for round := 1; ; round++ {
		if round > 1 {
			if !r.waitMysticetiPrevRoundReady(round-1, leaderWait) {
				return
			}
		}

		batch, reqSize, hasTx, ok := r.waitNextMysticetiWork(round)
		if !ok {
			return
		}

		var rawBatch []byte
		if hasTx {
			var err error
			rawBatch, err = message.SerializeBatch(batch)
			if err != nil {
				r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] Mysticeti serialize batch failed: %v", r.id, err))
				round--
				continue
			}
		}

		now := utils.MakeTimestamp()
		r.ngMu.Lock()
		if reqSize > 0 {
			r.ngLastReqSize = reqSize
		}
		r.ngEpochStartMs[round] = now
		if hasTx {
			r.ngSelfSlotStartMs[round] = now
		}
		r.ngMu.Unlock()

		if _, err := r.mysticeti.ProposeBlock(round, rawBatch); err != nil {
			if r.ctx.Err() != nil {
				return
			}
			r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] Mysticeti propose round %d failed: %v", r.id, round, err))
			return
		}
	}
}

// onMysticetiRoundCommit records deterministic total-order commits, Eva.log, Breakdown.log, and EpochOutcome.
func (r *Replica) onMysticetiRoundCommit(commit mysticeti.RoundCommit) {
	tUnpackStart := utils.MakeTimestamp()

	r.mu.Lock()
	benchMode := r.benchmarkMode
	r.mu.Unlock()

	var payloads [][]byte
	var requests [][]byte
	var selfCommittedRounds []int
	sampleReqSize := 0
	nonEmptyBlocks := 0
	totalTxs := 0

	for _, blk := range commit.OrderedBlocks {
		if blk == nil || len(blk.Payload) == 0 {
			continue
		}
		nonEmptyBlocks++
		if blk.Author == r.id {
			selfCommittedRounds = append(selfCommittedRounds, blk.Round)
		}
		if !benchMode {
			cp := make([]byte, len(blk.Payload))
			copy(cp, blk.Payload)
			payloads = append(payloads, cp)
		}
		if unpacked, err := message.DeserializeBatch(blk.Payload); err == nil {
			if sampleReqSize == 0 && len(unpacked) > 0 {
				sampleReqSize = len(unpacked[0])
			}
			totalTxs += len(unpacked)
			if !benchMode {
				requests = append(requests, unpacked...)
			}
		}
	}

	commitMs := utils.MakeTimestamp()
	unpackDur := commitMs - tUnpackStart
	if unpackDur < 0 {
		unpackDur = 0
	}
	orderDur := commit.DecideDurMs + unpackDur

	r.ngMu.Lock()
	if sampleReqSize == 0 {
		sampleReqSize = r.ngLastReqSize
	}

	var selfLatSum int64
	var selfLatCnt int64
	earliestStartMs := commitMs
	if st, ok := r.ngEpochStartMs[commit.Round]; ok && st < earliestStartMs {
		earliestStartMs = st
	}

	for _, sr := range selfCommittedRounds {
		if st, ok := r.ngSelfSlotStartMs[sr]; ok {
			if commitMs >= st {
				selfLatSum += (commitMs - st)
				selfLatCnt++
			}
			if st < earliestStartMs {
				earliestStartMs = st
			}
			delete(r.ngSelfSlotStartMs, sr)
		}
	}

	var e2eLatency int64
	if selfLatCnt > 0 {
		e2eLatency = selfLatSum / selfLatCnt
	} else if st, ok := r.ngEpochStartMs[commit.Round]; ok && commitMs >= st {
		e2eLatency = commitMs - st
	} else {
		e2eLatency = commit.RoundDissemDurMs + orderDur
	}
	if e2eLatency < orderDur {
		e2eLatency = orderDur
	}

	var cycleDur int64 = 1
	if nonEmptyBlocks > 0 {
		cycleStart := earliestStartMs
		if r.ngPrevCommitMs > cycleStart {
			cycleStart = r.ngPrevCommitMs
		}
		cycleDur = commitMs - cycleStart
		if cycleDur <= 0 {
			cycleDur = 1
		}
		r.ngPrevCommitMs = commitMs
	}

	pruneFloor := commit.Round - 64
	if pruneFloor > 0 {
		for s := range r.ngEpochStartMs {
			if s < pruneFloor {
				delete(r.ngEpochStartMs, s)
			}
		}
		for s := range r.ngSelfSlotStartMs {
			if s < pruneFloor {
				delete(r.ngSelfSlotStartMs, s)
			}
		}
	}
	r.ngMu.Unlock()

	dissemDur := commit.RoundDissemDurMs
	if dissemDur < 0 {
		dissemDur = 0
	}
	if dissemDur > e2eLatency-orderDur {
		dissemDur = e2eLatency - orderDur
	}
	certDur := e2eLatency - dissemDur - orderDur
	if certDur < 0 {
		certDur = 0
	}

	decidedVec := make([]int, len(commit.HighestByReplica))
	copy(decidedVec, commit.HighestByReplica)

	outcome := &EpochOutcome{
		Epoch:         commit.Round,
		DecidedVector: decidedVec,
		OutputSize:    nonEmptyBlocks,
		Payloads:      payloads,
		Requests:      requests,
		LatencyMs:     e2eLatency,
	}

	if nonEmptyBlocks > 0 {
		r.committedEpochs.Add(1)
		r.log.Print(true, logging.BreakdownLog,
			fmt.Sprintf("DAGDisseminate:CertPattern:CommitOrder %d %d %d", dissemDur, certDur, orderDur))

		avgBatch := totalTxs / nonEmptyBlocks
		if avgBatch <= 0 {
			avgBatch = 1
		}
		tput := int64(totalTxs*1000) / cycleDur
		tps := int64(r.q.QuorumSize()*avgBatch*1000) / cycleDur

		var anchorIDs []int64
		for _, a := range commit.ProposerAnchors {
			if a != nil {
				anchorIDs = append(anchorIDs, a.Author)
			} else {
				anchorIDs = append(anchorIDs, -1)
			}
		}
		summary := fmt.Sprintf("[Replica %d] *****Mysticeti round %d (anchors=%v) ends with %d blocks (%d txs), progress=%v, latency %d ms, throughput %d, tps %d",
			r.id, commit.Round, anchorIDs, nonEmptyBlocks, totalTxs, decidedVec, e2eLatency, tput, tps)
		log.Printf("%s", summary)
		r.log.Print(r.cfg.Verbose, logging.NormalLog, summary)

		evalLine := fmt.Sprintf("%d %d %d %d %d %d %d",
			r.q.FSize(), avgBatch, tput, tps, e2eLatency, sampleReqSize, nonEmptyBlocks)
		r.log.Print(true, logging.EvaluationLog, evalLine)
	}

	r.mu.Lock()
	r.outcomes[commit.Round] = outcome
	r.notifyOutcomeWaitersLocked(commit.Round, outcome)
	r.mu.Unlock()

	keepOutcomes := r.slidingSlotWindow()
	if benchMode {
		keepOutcomes = KeepHistoryEpochs
	}
	if commit.Round > keepOutcomes {
		r.clearHistory(commit.Round - keepOutcomes)
	}
}
