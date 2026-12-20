package consensus

import (
	"bytes"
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

const (
	retiChainPrefix     = "RETI-BFT-CHAIN-V1:"
	retiParallelLeaders = 4
)

type retiLeaderResult struct {
	leader     int
	startSlot  int
	endSlot    int
	recoveryID int
	skipped    bool
	isBot      bool
	vals       [][]byte
	err        error
}

type retiCommittedSlot struct {
	leader int
	slot   int
}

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

func retiPipelineWindow(cfg *config.Config) int {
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

func retiDrainSlots(cfg *config.Config) int {
	if isRemoteWANConfig(cfg) {
		return 2
	}
	return 1
}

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

func (r *Replica) handleRetiRepMsg(raw []byte) {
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

func (r *Replica) handleRetiBFTMVBAMsg(raw []byte) {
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
			r.handleRetiRepMsg(raw)
			return
		}
		if r.fastAPID != nil {
			r.fastAPID.HandleMsg(raw)
		}
		return
	}
	if msg, err := message.DeserializeAPIDMessage(b); err == nil && msg.Mtype == message.RETI_REP {
		r.handleRetiRepMsg(raw)
	}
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

func (r *Replica) waitNextRetiBatch(e int, maxLead int, drainSlots int) ([][]byte, int, bool, bool) {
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

func (r *Replica) waitForRetiReady(le int, drainSlots int) bool {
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

func (r *Replica) runRetiBFTTransmitter() {
	defer close(r.ngBroadcasterDone)

	wPipe := retiPipelineWindow(r.cfg)
	maxLead := 3 * wPipe
	drainSlots := retiDrainSlots(r.cfg)
	var prevDispersedHash []byte

	for e := 1; ; e++ {
		if e > wPipe {
			if !r.waitForRetiR(e - wPipe) {
				return
			}
		}

		batch, reqSize, hasTx, ok := r.waitNextRetiBatch(e, maxLead, drainSlots)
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

		r.fastAPID.DisperseWithDigest(e, payload, sum[:])
	}
}

func (r *Replica) runRetiBFTOrderer() {
	defer close(r.loopDone)

	const keepRepEpochs = 8
	const keepOutcomeEpochs = 32
	step := r.retiLEStep()
	drainSlots := retiDrainSlots(r.cfg)
	m := retiParallelLeaders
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

		if !r.waitForRetiReady(le, drainSlots) {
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
		results := make([]retiLeaderResult, len(leaders))
		for idx, k := range leaders {
			st := r.retiW[k]
			en := le
			if en > st+bMax-1 {
				en = st + bMax - 1
			}
			if r.retiSafeCap[k] >= st && r.retiSafeCap[k] < en {
				en = r.retiSafeCap[k]
			}
			results[idx] = retiLeaderResult{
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
		var committedSlots []retiCommittedSlot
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
				committedSlots = append(committedSlots, retiCommittedSlot{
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
