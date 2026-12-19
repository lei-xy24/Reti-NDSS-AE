package consensus

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"log"
	"bftlib/src/aba/coin"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/utils"
	"time"
)

type sqExchangeState struct {
	senders   map[int64]struct{}
	botCount  int
	hashCount map[string]int
}

type sqPullTarget struct {
	leader     int
	startEpoch int
	endEpoch   int
	endHash    []byte
}

func newSQExchangeState() *sqExchangeState {
	return &sqExchangeState{
		senders:   make(map[int64]struct{}),
		hashCount: make(map[string]int),
	}
}

func (r *Replica) signalSQWake() {
	if r.sqWakeCh == nil {
		return
	}
	select {
	case r.sqWakeCh <- struct{}{}:
	default:
	}
}

func (r *Replica) onSQPeerEpoch(_ int) {
	r.signalSQWake()
}

func (r *Replica) onSQSecondaryDeliver(_ int, _ int) {
	r.ngMu.Lock()
	r.ngCond.Broadcast()
	r.ngMu.Unlock()
}

func (r *Replica) maxSQPipelineLead() int {
	lead := r.cfg.NGPipelineDepth * r.n
	if lead < 2*r.n+4 {
		lead = 2*r.n + 4
	}
	return lead
}

func (r *Replica) getOrCreateSQExchangeLocked(ep int) *sqExchangeState {
	if r.sqExchanges == nil {
		r.sqExchanges = make(map[int]*sqExchangeState)
	}
	st, ok := r.sqExchanges[ep]
	if !ok {
		st = newSQExchangeState()
		r.sqExchanges[ep] = st
	}
	return st
}

// handleSQECRBCMsg processes PCBW_PROPOSE and on-demand SQ_PULL_REQ/RESP chain synchronization messages.
func (r *Replica) handleSQECRBCMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeSQMessage(env.Msg)
	if err != nil {
		return
	}
	if msg.Source < 0 || int(msg.Source) >= r.n {
		return
	}
	if !message.VerifyEnvelopeMAC(r.crypto, msg.Source, env) {
		r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid SQ ECRBC-chan MAC from node %d", msg.Source))
		return
	}

	switch msg.Mtype {
	case message.PCBW_PROPOSE:
		if r.pcbw != nil {
			r.pcbw.HandleProposeMsg(msg)
		}

	case message.SQ_PULL_REQ:
		if msg.Leader < 0 || msg.Leader >= r.n || msg.StartEpoch < 1 || msg.Epoch < msg.StartEpoch || len(msg.Hash) != sha256.Size {
			return
		}
		if chain, found := r.pcbw.GetChainProposals(msg.Leader, msg.StartEpoch, msg.Epoch, msg.Hash); found {
			resp := message.SQMessage{
				Mtype:      message.SQ_PULL_RESP,
				Epoch:      msg.Epoch,
				Source:     r.id,
				Leader:     msg.Leader,
				StartEpoch: msg.StartEpoch,
				Hash:       msg.Hash,
				Chain:      chain,
			}
			if rawResp, err := resp.Serialize(); err == nil {
				r.transport.SendTo(msg.Source, message.ECRBC, rawResp)
			}
		}

	case message.SQ_PULL_RESP:
		if msg.Leader < 0 || msg.Leader >= r.n || msg.StartEpoch < 1 || msg.Epoch < msg.StartEpoch || len(msg.Hash) != sha256.Size {
			return
		}
		wantLen := msg.Epoch - msg.StartEpoch + 1
		if len(msg.Chain) != wantLen {
			return
		}
		r.ngMu.Lock()
		active := r.sqActivePull
		matchesReq := active != nil &&
			active.leader == msg.Leader &&
			active.startEpoch == msg.StartEpoch &&
			active.endEpoch == msg.Epoch &&
			bytes.Equal(active.endHash, msg.Hash)
		var wantPrevAnchor []byte
		if matchesReq && msg.StartEpoch > 1 && msg.Leader < len(r.sqDeliveredHash) && r.sqDelivered[msg.Leader] == msg.StartEpoch-1 {
			if len(r.sqDeliveredHash[msg.Leader]) == sha256.Size {
				wantPrevAnchor = utils.CopyBytes(r.sqDeliveredHash[msg.Leader])
			}
		}
		r.ngMu.Unlock()
		if !matchesReq {
			return
		}

		// Cryptographically verify backwards hash chain from msg.Hash (epoch) down to msg.StartEpoch.
		expectedHash := msg.Hash
		for idx := wantLen - 1; idx >= 0; idx-- {
			rawBlk := msg.Chain[idx]
			sum := sha256.Sum256(rawBlk)
			if !bytes.Equal(sum[:], expectedHash) {
				r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[SQ Security] invalid pull chain hash from node %d", msg.Source))
				return
			}
			blk, err := message.DeserializeSQBlockProposal(rawBlk)
			if err != nil || blk.Sender != int64(msg.Leader) || blk.Epoch != msg.StartEpoch+idx {
				return
			}
			if blk.Epoch == 1 && len(blk.PrevHash) != 0 {
				return
			}
			if blk.Epoch > 1 && len(blk.PrevHash) != sha256.Size {
				return
			}
			expectedHash = blk.PrevHash
		}
		if len(wantPrevAnchor) == sha256.Size && !bytes.Equal(expectedHash, wantPrevAnchor) {
			r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[SQ Security] pull chain predecessor mismatch from node %d", msg.Source))
			return
		}
		r.pcbw.StoreVerifiedChain(msg.Leader, msg.StartEpoch, msg.Chain)
		r.ngMu.Lock()
		r.ngCond.Broadcast()
		r.ngMu.Unlock()
	}
}

// handleSQRBCMsg processes SQ_SEND exchange messages (SQ Fig. 7 line 66).
func (r *Replica) handleSQRBCMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializeSQMessage(env.Msg)
	if err != nil || msg.Mtype != message.SQ_SEND {
		return
	}
	if msg.Epoch <= 0 || msg.Source < 0 || int(msg.Source) >= r.n {
		return
	}
	if !message.VerifyEnvelopeMAC(r.crypto, msg.Source, env) {
		r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid SQ_SEND MAC from node %d", msg.Source))
		return
	}
	if !msg.IsBot && len(msg.Hash) != sha256.Size {
		return
	}

	r.ngMu.Lock()
	if msg.Epoch >= r.sqMinExchangeEpoch {
		st := r.getOrCreateSQExchangeLocked(msg.Epoch)
		if _, dup := st.senders[msg.Source]; !dup {
			st.senders[msg.Source] = struct{}{}
			if msg.IsBot {
				st.botCount++
			} else {
				st.hashCount[string(msg.Hash)]++
			}
			r.ngCond.Broadcast()
		}
	}
	r.ngMu.Unlock()
}

func (r *Replica) waitForSQExchangeOrSecondary(ep int, targetSlot int, leader int) ([]byte, bool, bool) {
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	for {
		if r.ctx.Err() != nil {
			return nil, true, false
		}
		st := r.getOrCreateSQExchangeLocked(ep)
		// Condition 1: f + 1 (SEND, r, *, m) with m != ⊥.
		for hKey, cnt := range st.hashCount {
			if cnt >= r.q.SQuorumSize() {
				return []byte(hKey), false, true
			}
		}
		// Condition 2: 2f + 1 (SEND, r, *, ⊥).
		if st.botCount >= r.q.QuorumSize() {
			return nil, true, true
		}
		// Condition 3: pcbw-s-delivered s-output_{targetSlot}[k_r] != ⊥.
		if secHash := r.pcbw.QuerySecondaryHash(targetSlot, leader); len(secHash) == sha256.Size {
			return secHash, false, true
		}
		r.ngCond.Wait()
	}
}

func (r *Replica) getOrPullSQChain(leader int, startEpoch int, endEpoch int, endHash []byte) ([][]byte, bool) {
	if chain, ok := r.pcbw.GetChainProposals(leader, startEpoch, endEpoch, endHash); ok {
		return chain, true
	}
	target := &sqPullTarget{
		leader:     leader,
		startEpoch: startEpoch,
		endEpoch:   endEpoch,
		endHash:    utils.CopyBytes(endHash),
	}
	r.ngMu.Lock()
	r.sqActivePull = target
	r.ngMu.Unlock()
	defer func() {
		r.ngMu.Lock()
		if r.sqActivePull == target {
			r.sqActivePull = nil
		}
		r.ngMu.Unlock()
	}()

	req := message.SQMessage{
		Mtype:      message.SQ_PULL_REQ,
		Epoch:      endEpoch,
		Source:     r.id,
		Leader:     leader,
		StartEpoch: startEpoch,
		Hash:       endHash,
	}
	if rawReq, err := req.Serialize(); err == nil {
		r.transport.Broadcast(message.ECRBC, rawReq)
	}

	// Retry pull periodically only if peers haven't answered yet while waiting on ngCond / ctx.
	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(150 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				if rawReq, err := req.Serialize(); err == nil {
					r.transport.Broadcast(message.ECRBC, rawReq)
				}
			}
		}
	}()

	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	for {
		if r.ctx.Err() != nil {
			return nil, false
		}
		if chain, ok := r.pcbw.GetChainProposals(leader, startEpoch, endEpoch, endHash); ok {
			return chain, true
		}
		r.ngCond.Wait()
	}
}

func (r *Replica) waitNextSQProposeBatch(ep int) ([][]byte, int, bool, bool) {
	maxLead := r.maxSQPipelineLead()
	for {
		if r.ctx.Err() != nil {
			return nil, 0, false, false
		}
		r.ngMu.Lock()
		ordEp := r.sqOrderEpoch
		canLead := (ep - ordEp) <= maxLead
		ownUndelivered := r.sqMyLastTxEpoch > r.sqDelivered[r.iid]
		deliveredSnap := utils.CopyIntSlice(r.sqDelivered)
		skipSnap := utils.CopyIntSlice(r.sqSkipDrainUpTo)
		r.ngMu.Unlock()

		maxNonEmpty := r.pcbw.MaxNonEmptyEpoch()
		needsDrain := ownUndelivered ||
			(maxNonEmpty > 0 && ordEp < maxNonEmpty) ||
			r.pcbw.HasUndeliveredNonEmpty(deliveredSnap, skipSnap)

		if canLead {
			if batch, reqSize, hasTx := r.queue.TryPopBatch(); hasTx {
				return batch, reqSize, true, true
			}
			if needsDrain {
				return nil, 0, false, true
			}
		}
		// Never block empty PCBW witness-carrier progression when peers have already reached ep
		// or while flushing the confirmation tail of an active non-empty epoch.
		if r.pcbw.MaxPeerEpoch() >= ep || (maxNonEmpty > 0 && ep <= maxNonEmpty+3 && ordEp < maxNonEmpty) {
			return nil, 0, false, true
		}

		select {
		case <-r.queue.NotifyChan():
		case <-r.sqWakeCh:
		case <-r.ctx.Done():
			return nil, 0, false, false
		}
	}
}

// runSQProposer drives the pipelined PCBW_r propose loop (SQ Fig. 7 lines 60-61 & Section 5).
func (r *Replica) runSQProposer() {
	defer close(r.ngBroadcasterDone)

	var prevHash []byte

	for ep := 1; ; ep++ {
		if ep > 1 {
			if err := r.pcbw.WaitProposeQuorum(r.ctx, ep-1); err != nil {
				return
			}
		}

		batch, reqSize, hasTx, ok := r.waitNextSQProposeBatch(ep)
		if !ok {
			return
		}

		var rawBatch []byte
		if hasTx {
			var err error
			rawBatch, err = message.SerializeBatch(batch)
			if err != nil {
				r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] SQ serialize batch failed: %v", r.id, err))
				ep--
				continue
			}
		}

		now := utils.MakeTimestamp()
		r.ngMu.Lock()
		if reqSize > 0 {
			r.ngLastReqSize = reqSize
		}
		r.sqProposeStartMs[ep] = now
		if hasTx {
			r.sqMyLastTxEpoch = ep
			r.sqSelfTxStartMs[ep] = now
		}
		r.ngMu.Unlock()

		blk := message.SQBlockProposal{
			Sender:   r.id,
			Epoch:    ep,
			PrevHash: prevHash,
			Batch:    rawBatch,
		}
		rawProp, err := blk.Serialize()
		if err != nil {
			r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] SQ serialize block proposal failed: %v", r.id, err))
			return
		}
		sum := sha256.Sum256(rawProp)
		prevHash = sum[:]

		r.pcbw.Broadcast(ep, rawProp)
	}
}

// runSQOrderer executes Election, Exchange, MBA, and Section 5 multi-block chain delivery for SQ_h (consensus = 25).
func (r *Replica) runSQOrderer() {
	defer close(r.loopDone)

	keepSlots := r.slidingSlotWindow()
	keepPCBW := 24 * r.n
	if keepPCBW < 1024 {
		keepPCBW = 1024
	}

	for ep := 1; ; ep++ {
		if ep > keepSlots {
			oldE := ep - keepSlots
			r.clearHistory(oldE)
			r.mba.ClearInstancesBefore(oldE + 1)
			r.aba.ClearEpoch(oldE)
			r.coin.ClearEpoch(oldE)
			r.pruneSQExchangeBefore(oldE + 1)
		}
		if ep > keepPCBW {
			r.pcbw.PruneEpochsBefore(ep - keepPCBW + 1)
		}

		// 1. Wait until PCBW_r pcbw-delivers (m_vec, cv_vec).
		_, cvVec, err := r.pcbw.WaitDeliver(r.ctx, ep)
		if err != nil {
			return
		}
		tPCBW := utils.MakeTimestamp()

		// 2. Low-threshold common-coin Election(r).
		kr, err := r.coin.WaitLeader(r.ctx, ep, coin.ElectionRound)
		if err != nil {
			return
		}
		tElec := utils.MakeTimestamp()

		// 3. Exchange phase: broadcast (SEND, r, i, cv_{targetSlot}[k_r]).
		// When a slow/crashed leader previously decided ⊥ at tip, all honest replicas deterministically
		// probe targetSlot = prevDeliv + 1 to recover any confirmed tail proposals before that leader went offline.
		r.ngMu.Lock()
		prevDeliv := r.sqDelivered[kr]
		fbSlot := r.sqFallbackSlot[kr]
		r.ngMu.Unlock()

		minActivePCBW := 1
		if ep > keepPCBW {
			minActivePCBW = ep - keepPCBW + 1
		}
		targetSlot := ep
		if fbSlot > prevDeliv && fbSlot < ep && fbSlot >= minActivePCBW {
			targetSlot = fbSlot
		}

		var myCV []byte
		if targetSlot == ep {
			if kr >= 0 && kr < len(cvVec) && len(cvVec[kr]) == sha256.Size {
				myCV = cvVec[kr]
			}
		} else {
			myCV = r.pcbw.QueryConfirmedHash(targetSlot, kr)
		}
		sendMsg := message.SQMessage{
			Mtype:  message.SQ_SEND,
			Epoch:  ep,
			Source: r.id,
			Leader: kr,
			IsBot:  len(myCV) == 0,
			Hash:   myCV,
		}
		if rawSend, err := sendMsg.Serialize(); err == nil {
			r.transport.Broadcast(message.RBC, rawSend)
		}

		var mbaHash []byte
		var mbaIsBot bool
		if len(myCV) == sha256.Size {
			mbaHash = myCV
			mbaIsBot = false
		} else {
			var ok bool
			mbaHash, mbaIsBot, ok = r.waitForSQExchangeOrSecondary(ep, targetSlot, kr)
			if !ok {
				return
			}
		}
		tExch := utils.MakeTimestamp()

		// 4. MBA phase + Section 5 batch-processing chain delivery (lastDelivered[k_r]+1 .. targetSlot).
		decidedHash, isBot, err := r.mba.ProposeAndWait(r.ctx, ep, mbaHash, mbaIsBot)
		if err != nil {
			return
		}

		var payloads [][]byte
		var requests [][]byte
		var sampleReqSize int
		var committedEpochs []int
		nonEmptyBlocks := 0
		totalTxs := 0

		r.mu.Lock()
		benchMode := r.benchmarkMode
		r.mu.Unlock()

		if !isBot && len(decidedHash) == sha256.Size && prevDeliv < targetSlot {
			chainRaw, ok := r.getOrPullSQChain(kr, prevDeliv+1, targetSlot, decidedHash)
			if !ok {
				return
			}
			for _, rawBlk := range chainRaw {
				blk, err := message.DeserializeSQBlockProposal(rawBlk)
				if err != nil || len(blk.Batch) == 0 {
					continue
				}
				nonEmptyBlocks++
				committedEpochs = append(committedEpochs, blk.Epoch)
				if !benchMode {
					cpBatch := make([]byte, len(blk.Batch))
					copy(cpBatch, blk.Batch)
					payloads = append(payloads, cpBatch)
				}
				if unpacked, err := message.DeserializeBatch(blk.Batch); err == nil {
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

		tMBA := utils.MakeTimestamp()

		r.ngMu.Lock()
		if !isBot {
			if prevDeliv < targetSlot {
				r.sqDelivered[kr] = targetSlot
				if kr >= 0 && kr < len(r.sqDeliveredHash) && len(decidedHash) == sha256.Size {
					r.sqDeliveredHash[kr] = utils.CopyBytes(decidedHash)
				}
			}
			r.sqFallbackSlot[kr] = 0
		} else if targetSlot < ep {
			r.sqFallbackSlot[kr] = 0
			if ep > r.sqSkipDrainUpTo[kr] {
				r.sqSkipDrainUpTo[kr] = ep
			}
		} else if prevDeliv+1 < ep {
			r.sqFallbackSlot[kr] = prevDeliv + 1
		}
		r.sqOrderEpoch = ep
		decidedVec := utils.CopyIntSlice(r.sqDelivered)
		minDeliv := r.sqDelivered[0]
		for j := 1; j < len(r.sqDelivered); j++ {
			if r.sqDelivered[j] < minDeliv {
				minDeliv = r.sqDelivered[j]
			}
		}
		if sampleReqSize == 0 {
			sampleReqSize = r.ngLastReqSize
		}
		proposeStart := r.sqProposeStartMs[ep]

		var latSum int64
		var latCnt int64
		earliestStartMs := tPCBW
		if proposeStart > 0 && proposeStart < earliestStartMs {
			earliestStartMs = proposeStart
		}
		for _, s := range committedEpochs {
			var st int64
			var exists bool
			if kr == r.iid {
				st, exists = r.sqSelfTxStartMs[s]
				delete(r.sqSelfTxStartMs, s)
			}
			if !exists {
				st, exists = r.sqProposeStartMs[s]
			}
			if exists {
				if tMBA >= st {
					latSum += (tMBA - st)
					latCnt++
				}
				if st < earliestStartMs {
					earliestStartMs = st
				}
			}
		}

		var cycleDur int64 = 1
		if nonEmptyBlocks > 0 {
			cycleStart := earliestStartMs
			if r.ngPrevCommitMs > cycleStart {
				cycleStart = r.ngPrevCommitMs
			}
			cycleDur = tMBA - cycleStart
			if cycleDur <= 0 {
				cycleDur = 1
			}
			r.ngPrevCommitMs = tMBA
		}

		pruneFloor := minDeliv - keepSlots
		boundedProxyFloor := ep - keepPCBW
		if boundedProxyFloor > pruneFloor {
			pruneFloor = boundedProxyFloor
		}
		if pruneFloor > 0 {
			for s := range r.sqProposeStartMs {
				if s < pruneFloor {
					delete(r.sqProposeStartMs, s)
				}
			}
		}
		selfFloor := 0
		if r.iid >= 0 && r.iid < len(r.sqDelivered) {
			selfFloor = r.sqDelivered[r.iid] - keepSlots
		}
		if boundedProxyFloor > selfFloor {
			selfFloor = boundedProxyFloor
		}
		if selfFloor > 0 {
			for s := range r.sqSelfTxStartMs {
				if s < selfFloor {
					delete(r.sqSelfTxStartMs, s)
				}
			}
		}
		newDelivK := r.sqDelivered[kr]
		r.ngMu.Unlock()

		if !isBot && newDelivK > keepSlots {
			r.pcbw.PruneSenderChainBefore(kr, newDelivK-keepSlots)
		}

		var proposeDur int64
		if proposeStart > 0 && tPCBW >= proposeStart {
			proposeDur = tPCBW - proposeStart
		}
		elecDur := tElec - tPCBW
		if elecDur < 0 {
			elecDur = 0
		}
		exchDur := tExch - tElec
		if exchDur < 0 {
			exchDur = 0
		}
		mbaDur := tMBA - tExch
		if mbaDur < 0 {
			mbaDur = 0
		}

		e2eLatency := tMBA - tPCBW
		if proposeStart > 0 && tMBA >= proposeStart {
			e2eLatency = tMBA - proposeStart
		}
		if latCnt > 0 {
			e2eLatency = latSum / latCnt
		}

		outcome := &EpochOutcome{
			Epoch:         ep,
			DecidedVector: decidedVec,
			OutputSize:    nonEmptyBlocks,
			Payloads:      payloads,
			Requests:      requests,
			LatencyMs:     e2eLatency,
		}

		if nonEmptyBlocks > 0 {
			r.committedEpochs.Add(1)
			bdLine := fmt.Sprintf("Propose:Election:Exchange:MBA %d %d %d %d", proposeDur, elecDur, exchDur, mbaDur)
			r.log.Print(true, logging.BreakdownLog, bdLine)

			avgBatch := totalTxs / nonEmptyBlocks
			if avgBatch <= 0 {
				avgBatch = 1
			}
			tput := int64(totalTxs*1000) / cycleDur
			tps := int64(r.q.QuorumSize()*avgBatch*1000) / cycleDur
			summary := fmt.Sprintf("[Replica %d] *****SQ epoch %d (leader=%d) ends with %d blocks (%d txs), progress=%v, latency %d ms, throughput %d, tps %d",
				r.id, ep, kr, nonEmptyBlocks, totalTxs, decidedVec, e2eLatency, tput, tps)
			log.Printf("%s", summary)
			r.log.Print(r.cfg.Verbose, logging.NormalLog, summary)
			evalLine := fmt.Sprintf("%d %d %d %d %d %d %d",
				r.q.FSize(), avgBatch, tput, tps, e2eLatency, sampleReqSize, nonEmptyBlocks)
			r.log.Print(true, logging.EvaluationLog, evalLine)
		}

		r.mu.Lock()
		r.outcomes[ep] = outcome
		r.notifyOutcomeWaitersLocked(ep, outcome)
		r.mu.Unlock()

		r.signalSQWake()
	}
}

func (r *Replica) pruneSQExchangeBefore(minEpoch int) {
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	if minEpoch > r.sqMinExchangeEpoch {
		r.sqMinExchangeEpoch = minEpoch
	}
	for ep := range r.sqExchanges {
		if ep < r.sqMinExchangeEpoch {
			delete(r.sqExchanges, ep)
		}
	}
}
