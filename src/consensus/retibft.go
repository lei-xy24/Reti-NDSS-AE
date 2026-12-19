package consensus

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/utils"
)

const retiChainPrefix = "RETI-BFT-CHAIN-V1:"

func computeRetiChainHash(prevDispersedHash []byte, rawBatch []byte) []byte {
	h := sha256.New()
	h.Write([]byte(retiChainPrefix))
	if len(prevDispersedHash) == sha256.Size {
		h.Write(prevDispersedHash)
	} else {
		var zero [sha256.Size]byte
		h.Write(zero[:])
	}
	h.Write(rawBatch)
	return h.Sum(nil)
}

func (r *Replica) pruneRetiTimingMapsLocked(le int, step int, minW int) {
	if step <= 0 {
		step = 1
	}
	transWindow := 4
	if 2*step > transWindow {
		transWindow = 2 * step
	}
	transFloor := le - transWindow
	if transFloor > 0 {
		for s := range r.ngTransDurMs {
			if s < transFloor {
				delete(r.ngTransDurMs, s)
			}
		}
	}

	maxProxyWindow := 8 * step
	if 2*r.n > maxProxyWindow {
		maxProxyWindow = 2 * r.n
	}
	epochFloor := minW - 4
	if bounded := le - maxProxyWindow; bounded > epochFloor {
		epochFloor = bounded
	}
	if epochFloor > 0 {
		for s := range r.ngEpochStartMs {
			if s < epochFloor {
				delete(r.ngEpochStartMs, s)
			}
		}
	}

	selfFloor := 0
	if r.iid >= 0 && r.iid < len(r.retiW) {
		selfFloor = r.retiW[r.iid] - 4
	}
	maxSelfWindow := 4 * maxProxyWindow
	if maxSelfWindow < 64 {
		maxSelfWindow = 64
	}
	if boundedSelf := le - maxSelfWindow; boundedSelf > selfFloor {
		selfFloor = boundedSelf
	}
	if selfFloor > 0 {
		for s := range r.ngSelfSlotStartMs {
			if s < selfFloor {
				delete(r.ngSelfSlotStartMs, s)
			}
		}
	}
}

func (r *Replica) signalRetiWake() {
	if r.retiWakeCh == nil {
		return
	}
	select {
	case r.retiWakeCh <- struct{}{}:
	default:
	}
}

// validateRetiBFTBundle checks Figure 8 lines 205-207: every slot in [startSlot, endSlot] must parse as a valid
// 32-byte chain hash h_{k,j} || v_{k,j}, and consecutive slots within the bundle must preserve hash-chain linkage.
func (r *Replica) validateRetiBFTBundle(_ int64, _ int, _ int, vals [][]byte) bool {
	if len(vals) == 0 {
		return false
	}
	for idx, raw := range vals {
		if len(raw) < sha256.Size {
			return false
		}
		if idx > 0 {
			prevSum := sha256.Sum256(vals[idx-1])
			expectedH := computeRetiChainHash(prevSum[:], raw[sha256.Size:])
			if !bytes.Equal(raw[:sha256.Size], expectedH) {
				return false
			}
		}
	}
	return true
}

// onRetiBFTDispersed implements Figure 8 lines 194-195:
// Upon completing the dispersal phase of APID_{j,e} and any APID_{j,e'} for e' < e, send a (REP, j) message to p_j.
func (r *Replica) onRetiBFTDispersed(dealer int64, slot int, val []byte) {
	if dealer < 0 || int(dealer) >= r.n || slot < 1 || len(val) < sha256.Size {
		return
	}
	dIdx := int(dealer)

	var ackSlots []int
	var wake bool

	r.ngMu.Lock()
	if slot < r.retiMinDispersedSlot[dIdx] {
		r.ngMu.Unlock()
		return
	}
	if r.retiDispersedSlots[dIdx] == nil {
		r.retiDispersedSlots[dIdx] = make(map[int]struct{})
	}
	_, alreadyHadSlot := r.retiDispersedSlots[dIdx][slot]
	r.retiDispersedSlots[dIdx][slot] = struct{}{}

	if !alreadyHadSlot && r.retiPeerSlotCount != nil {
		r.retiPeerSlotCount[slot]++
		if r.retiPeerSlotCount[slot] >= r.q.QuorumSize() {
			r.ngCond.Broadcast()
		}
	}
	if len(val) > sha256.Size && len(r.retiPeerLastTxSlot) == r.n {
		if slot > r.retiPeerLastTxSlot[dIdx] {
			r.retiPeerLastTxSlot[dIdx] = slot
			wake = true
		}
	}

	if slot > r.retiMaxPeerSlot {
		r.retiMaxPeerSlot = slot
		wake = true
	}

	// Advance contiguous prefix contigDispersed[dealer] = 1, 2, ... only when all prior slots are present.
	for {
		nextSlot := r.retiContigDispersed[dIdx] + 1
		if _, ok := r.retiDispersedSlots[dIdx][nextSlot]; !ok {
			break
		}
		r.retiContigDispersed[dIdx] = nextSlot
		ackSlots = append(ackSlots, nextSlot)
	}
	r.ngMu.Unlock()

	if wake {
		r.signalRetiWake()
	}

	for _, s := range ackSlots {
		rep := message.APIDMessage{
			Mtype:  message.RETI_REP,
			Epoch:  s,
			Source: r.id,
			Dealer: dealer,
		}
		if raw, err := rep.Serialize(); err == nil {
			r.transport.SendTo(dealer, message.MVBA, raw)
		}
	}
}

func (r *Replica) handleRetiBFTMVBAMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeAPIDMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Mtype != message.RETI_REP {
		return
	}
	if msg.Epoch < 1 || msg.Source < 0 || int(msg.Source) >= r.n || msg.Dealer != r.id {
		return
	}
	if !message.VerifyEnvelopeMAC(r.crypto, msg.Source, env) {
		r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid Reti-BFT REP MAC from node %d", msg.Source))
		return
	}

	r.ngMu.Lock()
	if msg.Epoch >= r.retiMinRepEpoch {
		senders := r.retiRepSenders[msg.Epoch]
		if senders == nil {
			senders = make(map[int64]struct{}, r.q.QuorumSize())
			r.retiRepSenders[msg.Epoch] = senders
		}
		if _, dup := senders[msg.Source]; !dup {
			senders[msg.Source] = struct{}{}
			if len(senders) >= r.q.QuorumSize() && !r.retiR[msg.Epoch] {
				r.retiR[msg.Epoch] = true
				if st, ok := r.ngEpochStartMs[msg.Epoch]; ok {
					if dur := utils.MakeTimestamp() - st; dur >= 0 {
						if _, exists := r.ngTransDurMs[msg.Epoch]; !exists {
							r.ngTransDurMs[msg.Epoch] = dur
						}
					}
				}
				r.ngCond.Broadcast()
			}
		}
	}
	r.ngMu.Unlock()
}

func splitRetiOrderBreakdown(t1, tAfterElec, orderDur, raDecideMs int64, hasRA bool) (int64, int64, int64) {
	elecDur := tAfterElec - t1
	if elecDur < 0 {
		elecDur = 0
	}
	if elecDur > orderDur {
		elecDur = orderDur
	}
	remOrder := orderDur - elecDur
	raDur := remOrder
	if hasRA {
		if raDecideMs <= tAfterElec {
			raDur = 0
		} else {
			raDur = raDecideMs - tAfterElec
			if raDur > remOrder {
				raDur = remOrder
			}
		}
	}
	rabaDur := remOrder - raDur
	return elecDur, raDur, rabaDur
}

func (r *Replica) retiLEStep() int {
	if r.cfg != nil && r.cfg.RetiLEStep > 1 {
		return r.cfg.RetiLEStep
	}
	return 1
}

func (r *Replica) computeRetiStepTransDurLocked(le int, step int) int64 {
	transDur := r.ngTransDurMs[le]
	delete(r.ngTransDurMs, le)
	if step > 1 {
		if stLast, okLast := r.ngEpochStartMs[le]; okLast {
			var extraSum int64
			for s := le - step + 1; s < le; s++ {
				if stS, okS := r.ngEpochStartMs[s]; okS && stLast > stS {
					extraSum += (stLast - stS)
				}
				delete(r.ngTransDurMs, s)
			}
			transDur += extraSum / int64(step)
		}
	}
	return transDur
}

func (r *Replica) maxRetiPipelineLead() int {
	step := r.retiLEStep()
	lead := 2 * step * r.cfg.NGPipelineDepth
	if lead < 4*step {
		lead = 4 * step
	}
	return lead
}

func (r *Replica) waitNextRetiTransmissionBatch(e int) ([][]byte, int, bool, bool) {
	maxLead := r.maxRetiPipelineLead()
	step := r.retiLEStep()
	for {
		if r.ctx.Err() != nil {
			return nil, 0, false, false
		}
		r.ngMu.Lock()
		canLead := (e - r.retiConsensusLE) <= maxLead
		peerAhead := r.retiMaxPeerSlot >= e
		anyUndelivered := r.hasUndeliveredRetiTxLocked() && (r.retiConsensusLE+step) >= e
		r.ngMu.Unlock()

		if canLead {
			if batch, reqSize, hasTx := r.queue.TryPopBatch(); hasTx {
				return batch, reqSize, true, true
			}
			if peerAhead || anyUndelivered {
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

func (r *Replica) waitForRetiR(epoch int) bool {
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	for !r.retiR[epoch] {
		if r.ctx.Err() != nil {
			return false
		}
		r.ngCond.Wait()
	}
	return true
}

// runRetiBFTTransmitter implements "The transmission process for epoch e" of Reti-BFT (Figure 8 lines 188-198).
func (r *Replica) runRetiBFTTransmitter() {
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
				r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] Reti-BFT serialize batch failed: %v", r.id, err))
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

		r.optAPID.Disperse(e, payload)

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

// runRetiBFTOrderer implements "The consensus process" of Reti-BFT (Figure 8 lines 199-214).
func (r *Replica) runRetiBFTOrderer() {
	defer close(r.loopDone)

	const keepRecoveryEpochs = 8
	step := r.retiLEStep()

	for roundIdx, le := 1, step; ; roundIdx, le = roundIdx+1, le+step {
		if roundIdx > keepRecoveryEpochs {
			r.clearHistory(roundIdx - keepRecoveryEpochs)
		}
		if le > keepRecoveryEpochs*step {
			oldLE := le - keepRecoveryEpochs*step
			r.optAPID.ClearRecoveriesBefore(oldLE + 1)
			r.aba.ClearEpoch(oldLE)
			r.coin.ClearEpoch(oldLE)
			r.highCoin.ClearEpoch(oldLE)
			r.pruneRetiRepState(oldLE)
		}

		if !r.waitForRetiR(le) {
			return
		}

		t1 := utils.MakeTimestamp()

		k, err := r.highCoin.WaitLeader(r.ctx, le, 0)
		if err != nil {
			return
		}
		tAfterElec := utils.MakeTimestamp()

		r.ngMu.Lock()
		startSlot := r.retiW[k]
		maxSeg := r.reti24MaxBundle
		r.ngMu.Unlock()
		if maxSeg <= 0 || maxSeg > message.MaxRetiBundleSlots {
			maxSeg = message.MaxRetiBundleSlots
		}
		endSlot := le
		if endSlot-startSlot+1 > maxSeg {
			endSlot = startSlot + maxSeg - 1
		}

		abaID := le*r.n + k
		var vals [][]byte
		isBot := true
		if startSlot <= endSlot {
			vals, isBot, err = r.optAPID.RecoverBundle(r.ctx, le, int64(k), startSlot, endSlot, abaID)
			if err != nil {
				return
			}
		}

		var payloads [][]byte
		var requests [][]byte
		var sampleReqSize int
		var committedSlots []int
		nonEmptySlots := 0
		totalTxs := 0
		r.mu.Lock()
		benchMode := r.benchmarkMode
		r.mu.Unlock()

		if !isBot && len(vals) > 0 {
			for idx, slotPayload := range vals {
				if len(slotPayload) <= sha256.Size {
					continue
				}
				rawBatch := slotPayload[sha256.Size:]
				nonEmptySlots++
				committedSlots = append(committedSlots, startSlot+idx)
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
		}

		t2 := utils.MakeTimestamp()
		orderDur := t2 - t1
		if orderDur < 0 {
			orderDur = 0
		}

		r.ngMu.Lock()
		if !isBot && endSlot+1 > r.retiW[k] {
			r.retiW[k] = endSlot + 1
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
		newWK := r.retiW[k]
		transDur := r.computeRetiStepTransDurLocked(le, step)

		earliestStartMs := t1
		for _, s := range committedSlots {
			var st int64
			var exists bool
			if k == r.iid {
				st, exists = r.ngSelfSlotStartMs[s]
				delete(r.ngSelfSlotStartMs, s)
			}
			if !exists {
				st, exists = r.ngEpochStartMs[s]
			}
			if exists && (earliestStartMs == 0 || st < earliestStartMs) {
				earliestStartMs = st
			}
		}

		// Reti-BFT 6-step fast-path epoch latency = Transmission(le) + Consensus(le) (Reti §VII-VIII Fig. 9a-9h).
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

		if !isBot {
			r.healRetiContigAfterCommit(k, endSlot)
		}
		if !isBot && newWK > 5 {
			pruneBefore := newWK - 4
			r.optAPID.PruneDealerSlotsBefore(int64(k), pruneBefore)
			r.pruneRetiDealerDispersedMeta(k, pruneBefore)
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
			raDecideMs, hasRA := r.optAPID.GetRecoveryRADecideMs(le)
			elecDur, raDur, rabaDur := splitRetiOrderBreakdown(t1, tAfterElec, orderDur, raDecideMs, hasRA)
			r.log.Print(true, logging.BreakdownLog,
				fmt.Sprintf("Transmission:Election:RA:RABA %d %d %d %d", transDur, elecDur, raDur, rabaDur))

			avgBatch := totalTxs / nonEmptySlots
			if avgBatch <= 0 {
				avgBatch = 1
			}
			tput := int64(totalTxs*1000) / cycleDur
			tps := int64(r.q.QuorumSize()*avgBatch*1000) / cycleDur
			summary := fmt.Sprintf("[Replica %d] *****Reti-BFT epoch %d (leader=%d) ends with %d blocks (%d txs), progress=%v, latency %d ms, throughput %d, tps %d",
				r.id, le, k, nonEmptySlots, totalTxs, decidedVec, e2eLatency, tput, tps)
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

func (r *Replica) pruneRetiRepState(oldEpoch int) {
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	if oldEpoch+1 > r.retiMinRepEpoch {
		r.retiMinRepEpoch = oldEpoch + 1
	}
	for ep := range r.retiRepSenders {
		if ep < r.retiMinRepEpoch {
			delete(r.retiRepSenders, ep)
		}
	}
	for ep := range r.retiR {
		if ep < r.retiMinRepEpoch {
			delete(r.retiR, ep)
		}
	}
	if r.retiPeerSlotCount != nil {
		for ep := range r.retiPeerSlotCount {
			if ep < r.retiMinRepEpoch {
				delete(r.retiPeerSlotCount, ep)
			}
		}
	}
}

// healRetiContigAfterCommit bridges any missing local APID dispersal gap [prevContig+1 .. committedEnd]
// once consensus has recovered and committed dealerIdx's bundle up to committedEnd, emitting idempotent
// RETI_REP acknowledgements for both the healed gap slots themselves and any buffered subsequent slots.
func (r *Replica) healRetiContigAfterCommit(dealerIdx int, committedEnd int) {
	if dealerIdx < 0 || dealerIdx >= r.n || committedEnd < 1 {
		return
	}
	var ackSlots []int
	r.ngMu.Lock()
	if r.retiContigDispersed[dealerIdx] < committedEnd {
		for s := r.retiContigDispersed[dealerIdx] + 1; s <= committedEnd; s++ {
			ackSlots = append(ackSlots, s)
		}
		r.retiContigDispersed[dealerIdx] = committedEnd
		for {
			nextSlot := r.retiContigDispersed[dealerIdx] + 1
			if _, ok := r.retiDispersedSlots[dealerIdx][nextSlot]; !ok {
				break
			}
			r.retiContigDispersed[dealerIdx] = nextSlot
			ackSlots = append(ackSlots, nextSlot)
		}
	}
	r.ngMu.Unlock()

	for _, s := range ackSlots {
		rep := message.APIDMessage{
			Mtype:  message.RETI_REP,
			Epoch:  s,
			Source: r.id,
			Dealer: int64(dealerIdx),
		}
		if raw, err := rep.Serialize(); err == nil {
			r.transport.SendTo(int64(dealerIdx), message.MVBA, raw)
		}
	}
}

func (r *Replica) pruneRetiDealerDispersedMeta(dealerIdx int, minSlot int) {
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	if dealerIdx < 0 || dealerIdx >= r.n || minSlot <= r.retiMinDispersedSlot[dealerIdx] {
		return
	}
	r.retiMinDispersedSlot[dealerIdx] = minSlot
	for s := range r.retiDispersedSlots[dealerIdx] {
		if s < minSlot {
			delete(r.retiDispersedSlots[dealerIdx], s)
		}
	}
}
