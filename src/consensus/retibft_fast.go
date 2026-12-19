package consensus

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"bftlib/src/config"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/utils"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

const retiFastParallelLeaders = 4

func isRemoteWANConfig(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, rep := range cfg.Replicas {
		h := strings.TrimSpace(strings.ToLower(rep.Host))
		if h != "" && h != "127.0.0.1" && h != "localhost" && h != "::1" {
			return true
		}
	}
	return false
}

func retiFastPipelineWindow(cfg *config.Config) int {
	depth := 1
	step := 1
	if cfg != nil {
		if cfg.NGPipelineDepth > 0 {
			depth = cfg.NGPipelineDepth
		}
		if cfg.RetiLEStep > 1 {
			step = cfg.RetiLEStep
		}
	}
	w := 4 * depth
	if w < 4 {
		w = 4
	}
	if step > 1 && w < 3*step {
		w = 3 * step
	}
	capW := 6 * step
	if cfg != nil && !isRemoteWANConfig(cfg) && cfg.MaxBatchSize >= 10000 {
		capW = 4 * step
	}
	if w > capW {
		w = capW
	}
	return w
}

func retiFastDrainSlots(cfg *config.Config) int {
	if isRemoteWANConfig(cfg) {
		return 2
	}
	return 1
}

// deriveFairDistinctLeaders deterministically selects m = min(m0, n) distinct leaders from the
// candidate pool of size max(m, quorumSize) containing the replicas least recently selected by
// consensus, permuted unpredictably by the high-threshold common-coin seed.
// Because lastPicked is updated exclusively from consensus-agreed leaders at each epoch le,
// all honest replicas derive the exact same leader tuple at every epoch while preventing
// Coupon-Collector stranding of trans-oceanic replicas.
func deriveFairDistinctLeaders(seed []byte, n int, m int, quorumSize int, lastPicked []int) []int {
	if n <= 0 || m <= 0 {
		return nil
	}
	if m > n {
		m = n
	}
	ranked := make([]int, n)
	for i := 0; i < n; i++ {
		ranked[i] = i
	}
	sort.Slice(ranked, func(a, b int) bool {
		ia, ib := ranked[a], ranked[b]
		la, lb := 0, 0
		if ia < len(lastPicked) {
			la = lastPicked[ia]
		}
		if ib < len(lastPicked) {
			lb = lastPicked[ib]
		}
		if la != lb {
			return la < lb
		}
		return ia < ib
	})

	poolSize := quorumSize
	if poolSize < m {
		poolSize = m
	}
	if poolSize > n {
		poolSize = n
	}
	pool := ranked[:poolSize]

	var ctr uint32
	var block [sha256.Size]byte
	avail := 0
	for i := 0; i < m; i++ {
		if avail < 8 {
			h := sha256.New()
			h.Write([]byte("RETI-BFT-FAST-LEADERS-V1:"))
			h.Write(seed)
			var cb [4]byte
			binary.BigEndian.PutUint32(cb[:], ctr)
			h.Write(cb[:])
			sum := h.Sum(nil)
			copy(block[:], sum)
			ctr++
			avail = sha256.Size
		}
		off := sha256.Size - avail
		rnd := binary.BigEndian.Uint64(block[off : off+8])
		avail -= 8
		rem := poolSize - i
		pick := i + int(rnd%uint64(rem))
		pool[i], pool[pick] = pool[pick], pool[i]
	}
	out := make([]int, m)
	copy(out, pool[:m])
	return out
}

func (r *Replica) handleRetiBFTFastMVBAMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok || len(env.Msg) < 8 {
		return
	}
	b := env.Msg
	if b[0] == 'R' && b[1] == 'R' && b[2] == 'A' {
		if r.fastCTRA != nil {
			r.fastCTRA.HandleMsg(raw)
		}
		return
	}
	if b[0] == 'R' && b[1] == 'A' && b[2] == 'P' {
		mtype := message.TypeOfMessage(int32(binary.BigEndian.Uint32(b[4:8])))
		if mtype == message.RETI_REP {
			r.handleRetiBFTMVBAMsg(raw)
			return
		}
		if r.fastAPID != nil {
			r.fastAPID.HandleMsg(raw)
		}
		return
	}
	if msg, err := message.DeserializeAPIDMessage(b); err == nil && msg.Mtype == message.RETI_REP {
		r.handleRetiBFTMVBAMsg(raw)
	}
}

func (r *Replica) hasUndeliveredRetiTxLocked() bool {
	if r.retiMyLastTxEpoch >= r.retiW[r.iid] {
		return true
	}
	for j := 0; j < len(r.retiPeerLastTxSlot) && j < len(r.retiW); j++ {
		if r.retiPeerLastTxSlot[j] >= r.retiW[j] {
			return true
		}
	}
	return false
}

func (r *Replica) waitNextRetiFastBatch(e int, maxLead int, drainSlots int) ([][]byte, int, bool, bool) {
	step := r.retiLEStep()
	for {
		if r.ctx.Err() != nil {
			return nil, 0, false, false
		}
		r.ngMu.Lock()
		canLead := (e - r.retiConsensusLE) <= maxLead
		peerAhead := r.retiMaxPeerSlot >= e
		needDrainCarrier := r.hasUndeliveredRetiTxLocked() && (r.retiConsensusLE+step+drainSlots) >= e-1
		r.ngMu.Unlock()

		if canLead {
			if batch, reqSize, hasTx := r.queue.TryPopBatch(); hasTx {
				return batch, reqSize, true, true
			}
			if peerAhead || needDrainCarrier {
				return nil, 0, false, true
			}
		}

		select {
		case <-r.queue.NotifyChan():
		case <-r.retiWakeCh:
		case <-r.ctx.Done():
			return nil, 0, false, false
		}
	}
}

func (r *Replica) waitForRetiFastReady(le int, drainSlots int) bool {
	quorum := r.q.QuorumSize()
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	for !(r.retiR[le] && r.retiR[le+drainSlots] && r.retiPeerSlotCount[le] >= quorum) {
		if r.ctx.Err() != nil {
			return false
		}
		r.ngCond.Wait()
	}
	return true
}

// runRetiBFTFastTransmitter implements Mechanism 1 of Reti-BFT-Fast (consensus = 28):
// Zero-RS SHA256-committed dispersal over a bounded in-flight pipeline window W_pipe with physical
// data/control TCP lane separation.
func (r *Replica) runRetiBFTFastTransmitter() {
	defer close(r.ngBroadcasterDone)

	wPipe := retiFastPipelineWindow(r.cfg)
	maxLead := 3 * wPipe
	drainSlots := retiFastDrainSlots(r.cfg)
	var prevDispersedHash []byte

	for e := 1; ; e++ {
		// Mechanism 1: bounded pipeline credit window (at most wPipe unconfirmed slots in flight).
		if e > wPipe {
			if !r.waitForRetiR(e - wPipe) {
				return
			}
		}

		batch, reqSize, hasTx, ok := r.waitNextRetiFastBatch(e, maxLead, drainSlots)
		if !ok {
			return
		}

		var payload []byte
		if hasTx {
			var err error
			payload, err = message.SerializeBatchWithPrefix(sha256.Size, batch)
			if err != nil {
				r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] Reti-BFT-Fast serialize batch failed: %v", r.id, err))
				e--
				continue
			}
		} else {
			payload = make([]byte, sha256.Size)
		}

		tDisp0 := utils.MakeTimestamp()
		r.ngMu.Lock()
		if reqSize > 0 {
			r.ngLastReqSize = reqSize
		}
		r.ngEpochStartMs[e] = tDisp0
		if hasTx {
			r.retiMyLastTxEpoch = e
			r.ngSelfSlotStartMs[e] = tDisp0
		}
		r.ngMu.Unlock()

		chainHash := computeRetiChainHash(prevDispersedHash, payload[sha256.Size:])
		copy(payload[:sha256.Size], chainHash)

		sum := sha256.Sum256(payload)
		prevDispersedHash = sum[:]

		r.fastAPID.DisperseWithDigest(e, payload, sum[:])
	}
}

// runRetiBFTFastOrderer implements Mechanisms 2 & 3 of Reti-BFT-Fast (consensus = 28):
//   - Mechanism 2: D-slot cross-continental drain buffer + local quorum dispersal pacing + missing-slot grace debounce.
//   - Mechanism 3: Coin-permuted fair leader coverage + consensus-agreed adaptive prefix upper bound end_r <= le
//     (retiSafeCap) so slow or partially-crashed leaders still commit their dispersed prefix via the 0-RS fast path.
func (r *Replica) runRetiBFTFastOrderer() {
	defer close(r.loopDone)

	const keepRepEpochs = 8
	const keepOutcomeEpochs = 32
	step := r.retiLEStep()
	drainSlots := retiFastDrainSlots(r.cfg)
	m := retiFastParallelLeaders
	if m > r.n {
		m = r.n
	}
	bMax := (2*step*r.n + m - 1) / m
	if bMax < 8*step {
		bMax = 8 * step
	}
	if bMax > message.MaxRetiBundleSlots {
		bMax = message.MaxRetiBundleSlots
	}

	for roundIdx, le := 1, step; ; roundIdx, le = roundIdx+1, le+step {
		if roundIdx > keepOutcomeEpochs {
			r.clearHistory(roundIdx - keepOutcomeEpochs)
		}
		if le > keepRepEpochs*step {
			r.pruneRetiRepState(le - keepRepEpochs*step)
		}
		if prunedLE := r.fastAPID.PruneRecoveriesBudgeted(le, step); prunedLE > 0 {
			r.aba.ClearEpoch(prunedLE)
			r.coin.ClearEpoch(prunedLE)
			r.highCoin.ClearEpoch(prunedLE)
		}

		if !r.waitForRetiFastReady(le, drainSlots) {
			return
		}

		t1 := utils.MakeTimestamp()

		seed, err := r.highCoin.WaitCoinBytes(r.ctx, le, 0)
		if err != nil {
			return
		}

		r.ngMu.Lock()
		leaders := deriveFairDistinctLeaders(seed, r.n, m, r.q.QuorumSize(), r.retiLastPickedLE)
		for _, k := range leaders {
			r.retiLastPickedLE[k] = le
		}
		tAfterElec := utils.MakeTimestamp()
		results := make([]retiOptLeaderResult, len(leaders))
		for idx, k := range leaders {
			st := r.retiW[k]
			en := le
			if en > st+bMax-1 {
				en = st + bMax - 1
			}
			// Mechanism 3: apply consensus-agreed adaptive prefix cap when a slow/crashed leader previously fell behind le.
			if r.retiSafeCap[k] >= st && r.retiSafeCap[k] < en {
				en = r.retiSafeCap[k]
			}
			results[idx] = retiOptLeaderResult{
				leader:     k,
				startSlot:  st,
				endSlot:    en,
				recoveryID: le*r.n + k,
				skipped:    st > en,
			}
		}
		r.ngMu.Unlock()

		var canceled atomic.Bool
		var wg sync.WaitGroup
		for idx := range results {
			if results[idx].skipped {
				results[idx].isBot = true
				continue
			}
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				item := &results[i]
				vals, isBot, recErr := r.fastAPID.RecoverBundle(
					r.ctx,
					item.recoveryID,
					int64(item.leader),
					item.startSlot,
					item.endSlot,
					item.recoveryID,
				)
				if recErr != nil {
					item.err = recErr
					canceled.Store(true)
					return
				}
				item.isBot = isBot
				item.vals = vals
			}(idx)
		}
		wg.Wait()
		if canceled.Load() {
			return
		}

		var payloads [][]byte
		var requests [][]byte
		var sampleReqSize int
		var committedSlots []retiOptCommittedSlot
		nonEmptySlots := 0
		totalTxs := 0

		r.mu.Lock()
		benchMode := r.benchmarkMode
		r.mu.Unlock()

		for idx := range results {
			item := &results[idx]
			if item.skipped || item.isBot || len(item.vals) == 0 {
				continue
			}
			for sOff, slotPayload := range item.vals {
				if len(slotPayload) <= sha256.Size {
					continue
				}
				rawBatch := slotPayload[sha256.Size:]
				nonEmptySlots++
				committedSlots = append(committedSlots, retiOptCommittedSlot{
					leader: item.leader,
					slot:   item.startSlot + sOff,
				})
				if !benchMode {
					cpBatch := make([]byte, len(rawBatch))
					copy(cpBatch, rawBatch)
					payloads = append(payloads, cpBatch)
				}
				if unpacked, err := message.DeserializeBatch(rawBatch); err == nil {
					if sampleReqSize == 0 && len(unpacked) > 0 {
						sampleReqSize = len(unpacked[0])
					}
					totalTxs += len(unpacked)
					if !benchMode {
						requests = append(requests, unpacked...)
					}
				}
			}
			item.vals = nil
			r.fastAPID.ReleaseRecoveryPayloads(item.recoveryID)
		}

		t2 := utils.MakeTimestamp()
		orderDur := t2 - t1
		if orderDur < 0 {
			orderDur = 0
		}

		type pruneItem struct {
			leader int
			newW   int
		}
		var toPrune []pruneItem

		r.ngMu.Lock()
		for idx := range results {
			item := &results[idx]
			if item.skipped {
				continue
			}
			if !item.isBot {
				if item.endSlot+1 > r.retiW[item.leader] {
					r.retiW[item.leader] = item.endSlot + 1
				}
				r.retiSafeCap[item.leader] = 0
				toPrune = append(toPrune, pruneItem{leader: item.leader, newW: r.retiW[item.leader]})
			} else {
				// Deterministically shrink the recovery upper bound below item.endSlot so any dispersed
				// prefix [startSlot .. cap] commits via the 0-RS fast path on the next election.
				if item.endSlot > item.startSlot {
					r.retiSafeCap[item.leader] = item.startSlot + (item.endSlot-item.startSlot-1)/2
				} else {
					r.retiSafeCap[item.leader] = 0
				}
			}
		}
		r.retiConsensusLE = le
		decidedVec := make([]int, r.n)
		minW := r.retiW[0]
		for j := 0; j < r.n; j++ {
			decidedVec[j] = r.retiW[j] - 1
			if r.retiW[j] < minW {
				minW = r.retiW[j]
			}
		}
		if sampleReqSize == 0 {
			sampleReqSize = r.ngLastReqSize
		}
		transDur := r.computeRetiStepTransDurLocked(le, step)

		earliestStartMs := t1
		for _, cs := range committedSlots {
			var st int64
			var exists bool
			if cs.leader == r.iid {
				st, exists = r.ngSelfSlotStartMs[cs.slot]
				delete(r.ngSelfSlotStartMs, cs.slot)
			}
			if !exists {
				st, exists = r.ngEpochStartMs[cs.slot]
			}
			if exists && (earliestStartMs == 0 || st < earliestStartMs) {
				earliestStartMs = st
			}
		}

		e2eLatency := transDur + orderDur

		var cycleDur int64 = 1
		if nonEmptySlots > 0 {
			cycleStart := earliestStartMs
			if r.ngPrevCommitMs > cycleStart {
				cycleStart = r.ngPrevCommitMs
			}
			cycleDur = t2 - cycleStart
			if cycleDur <= 0 {
				cycleDur = 1
			}
			r.ngPrevCommitMs = t2
		}

		r.pruneRetiTimingMapsLocked(le, step, minW)
		r.ngMu.Unlock()

		for _, pi := range toPrune {
			r.healRetiContigAfterCommit(pi.leader, pi.newW-1)
			if pi.newW > 1 {
				pruneBefore := pi.newW
				r.fastAPID.PruneDealerSlotsBefore(int64(pi.leader), pruneBefore)
				r.pruneRetiDealerDispersedMeta(pi.leader, pruneBefore)
			}
		}

		outcome := &EpochOutcome{
			Epoch:         roundIdx,
			DecidedVector: decidedVec,
			OutputSize:    nonEmptySlots,
			Payloads:      payloads,
			Requests:      requests,
			LatencyMs:     e2eLatency,
		}

		if nonEmptySlots > 0 {
			r.committedEpochs.Add(1)
			var maxRADecideMs int64
			var anyRA bool
			for idx := range results {
				if results[idx].skipped || results[idx].isBot {
					continue
				}
				if ms, hasRA := r.fastAPID.GetRecoveryRADecideMs(results[idx].recoveryID); hasRA {
					anyRA = true
					if ms > maxRADecideMs {
						maxRADecideMs = ms
					}
				}
			}
			elecDur, raDur, rabaDur := splitRetiOrderBreakdown(t1, tAfterElec, orderDur, maxRADecideMs, anyRA)
			r.log.Print(true, logging.BreakdownLog,
				fmt.Sprintf("Transmission:Election:RA:RABA %d %d %d %d", transDur, elecDur, raDur, rabaDur))

			avgBatch := totalTxs / nonEmptySlots
			if avgBatch <= 0 {
				avgBatch = 1
			}
			tput := int64(totalTxs*1000) / cycleDur
			tps := int64(r.q.QuorumSize()*avgBatch*1000) / cycleDur
			summary := fmt.Sprintf("[Replica %d] *****Reti-BFT epoch %d (leaders=%v) ends with %d blocks (%d txs), progress=%v, latency %d ms, throughput %d, tps %d",
				r.id, le, leaders, nonEmptySlots, totalTxs, decidedVec, e2eLatency, tput, tps)
			log.Printf("%s", summary)
			r.log.Print(r.cfg.Verbose, logging.NormalLog, summary)
			evalLine := fmt.Sprintf("%d %d %d %d %d %d %d",
				r.q.FSize(), avgBatch, tput, tps, e2eLatency, sampleReqSize, nonEmptySlots)
			r.log.Print(true, logging.EvaluationLog, evalLine)
		}

		r.mu.Lock()
		r.outcomes[roundIdx] = outcome
		r.notifyOutcomeWaitersLocked(roundIdx, outcome)
		r.mu.Unlock()

		r.signalRetiWake()
	}
}
