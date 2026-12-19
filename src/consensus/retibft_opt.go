package consensus

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/utils"
	"sync"
	"sync/atomic"
)

const retiOptParallelLeaders = 4

// deriveDistinctLeaders deterministically selects m = min(m0, n) distinct leader indices in [0, n-1]
// from a single high-threshold common-coin digest (reti.md Section 5.1 line 356).
func deriveDistinctLeaders(seed []byte, n int, m int) []int {
	if n <= 0 || m <= 0 {
		return nil
	}
	if m > n {
		m = n
	}
	pool := make([]int, n)
	for i := 0; i < n; i++ {
		pool[i] = i
	}
	var ctr uint32
	var block [sha256.Size]byte
	avail := 0
	for i := 0; i < m; i++ {
		if avail < 8 {
			h := sha256.New()
			h.Write([]byte("RETI-BFT-OPT-LEADERS-V1:"))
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
		rem := n - i
		pick := i + int(rnd%uint64(rem))
		pool[i], pool[pick] = pool[pick], pool[i]
	}
	out := make([]int, m)
	copy(out, pool[:m])
	return out
}

func (r *Replica) handleRetiBFTOptMVBAMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok || len(env.Msg) < 8 {
		return
	}
	b := env.Msg
	if b[0] == 'R' && b[1] == 'R' && b[2] == 'A' {
		if r.optCTRA != nil {
			r.optCTRA.HandleMsg(raw)
		}
		return
	}
	if b[0] == 'R' && b[1] == 'A' && b[2] == 'P' {
		mtype := message.TypeOfMessage(int32(binary.BigEndian.Uint32(b[4:8])))
		if mtype == message.RETI_REP {
			r.handleRetiBFTMVBAMsg(raw)
			return
		}
		if r.lazyOptAPID != nil {
			r.lazyOptAPID.HandleMsg(raw)
		}
		return
	}
	// Fallback for msgpack-encoded control messages if any.
	if msg, err := message.DeserializeAPIDMessage(b); err == nil && msg.Mtype == message.RETI_REP {
		r.handleRetiBFTMVBAMsg(raw)
	}
}

// runRetiBFTOptTransmitter implements "The transmission process for epoch e" of Reti-BFT-Opt (reti.md Section 5.1 lines 342-351).
func (r *Replica) runRetiBFTOptTransmitter() {
	defer close(r.ngBroadcasterDone)

	var prevDispersedHash []byte

	for e := 1; ; e++ {
		batch, reqSize, hasTx, ok := r.waitNextRetiTransmissionBatch(e)
		if !ok {
			return
		}

		var payload []byte
		if hasTx {
			var err error
			payload, err = message.SerializeBatchWithPrefix(sha256.Size, batch)
			if err != nil {
				r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] Reti-BFT-Opt serialize batch failed: %v", r.id, err))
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

		r.lazyOptAPID.Disperse(e, payload)

		if !r.waitForRetiR(e) {
			return
		}
		if transDur := utils.MakeTimestamp() - tDisp0; transDur >= 0 {
			r.ngMu.Lock()
			r.ngTransDurMs[e] = transDur
			r.ngMu.Unlock()
		}
	}
}

type retiOptLeaderResult struct {
	leader     int
	startSlot  int
	endSlot    int
	recoveryID int
	skipped    bool
	isBot      bool
	vals       [][]byte
	err        error
}

type retiOptCommittedSlot struct {
	leader int
	slot   int
}

// runRetiBFTOptOrderer implements "The consensus process for epoch le" of Reti-BFT-Opt (reti.md Section 5.1 lines 353-369).
func (r *Replica) runRetiBFTOptOrderer() {
	defer close(r.loopDone)

	const keepRepEpochs = 8
	const keepOutcomeEpochs = 32
	step := r.retiLEStep()
	m := retiOptParallelLeaders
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
		if prunedLE := r.lazyOptAPID.PruneRecoveriesBudgeted(le, step); prunedLE > 0 {
			r.aba.ClearEpoch(prunedLE)
			r.coin.ClearEpoch(prunedLE)
			r.highCoin.ClearEpoch(prunedLE)
		}

		if !r.waitForRetiR(le) {
			return
		}

		t1 := utils.MakeTimestamp()

		seed, err := r.highCoin.WaitCoinBytes(r.ctx, le, 0)
		if err != nil {
			return
		}
		leaders := deriveDistinctLeaders(seed, r.n, m)
		tAfterElec := utils.MakeTimestamp()

		results := make([]retiOptLeaderResult, len(leaders))
		r.ngMu.Lock()
		for idx, k := range leaders {
			st := r.retiW[k]
			en := le
			if en > st+bMax-1 {
				en = st + bMax - 1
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
				vals, isBot, recErr := r.lazyOptAPID.RecoverBundle(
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
			r.lazyOptAPID.ReleaseRecoveryPayloads(item.recoveryID)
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
			if !item.skipped && !item.isBot {
				if item.endSlot+1 > r.retiW[item.leader] {
					r.retiW[item.leader] = item.endSlot + 1
				}
				toPrune = append(toPrune, pruneItem{leader: item.leader, newW: r.retiW[item.leader]})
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
			if pi.newW > 1 {
				r.healRetiContigAfterCommit(pi.leader, pi.newW-1)
				pruneBefore := pi.newW
				r.lazyOptAPID.PruneDealerSlotsBefore(int64(pi.leader), pruneBefore)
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
				if ms, hasRA := r.lazyOptAPID.GetRecoveryRADecideMs(results[idx].recoveryID); hasRA {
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
			summary := fmt.Sprintf("[Replica %d] *****Reti-BFT-Opt epoch %d (leaders=%v) ends with %d blocks (%d txs), progress=%v, latency %d ms, throughput %d, tps %d",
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
