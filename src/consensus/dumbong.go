package consensus

import (
	"crypto/sha256"
	"fmt"
	"log"
	"bftlib/src/broadcast/qcbroadcast"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/utils"
	"sort"
	"sync"
	"time"

	"github.com/vmihailenco/msgpack"
)

const KeepHistorySlots = 20

type slotTarget struct {
	sender int64
	slot   int
}

type dumbongProposal struct {
	Certs []qcbroadcast.SlotCert
}

func (r *Replica) isLoopbackCluster() bool {
	return !isRemoteWANConfig(r.cfg)
}

func (r *Replica) onQCBroadcastProgress(_ []qcbroadcast.SlotCert) {
	r.ngMu.Lock()
	r.ngCond.Broadcast()
	r.ngMu.Unlock()
}

func (r *Replica) waitForQCBroadcastProposal(ordered []int) ([]qcbroadcast.SlotCert, bool) {
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	for {
		if r.ctx.Err() != nil {
			return nil, false
		}
		if certs, ok := r.qcbc.BuildProposalSnapshot(ordered); ok {
			return certs, true
		}
		r.ngCond.Wait()
	}
}

// validateQCProgressVector checks non-shrinking slots, >= n-f progress over ordered, and optional fairnessBeta bound.
func (r *Replica) validateQCProgressVector(ordered []int, slots []int) bool {
	if len(ordered) != r.n || len(slots) != r.n {
		return false
	}
	deltas := make([]int, r.n)
	inc := 0
	maxDelta := 0
	for j := 0; j < r.n; j++ {
		if slots[j] < ordered[j] {
			return false
		}
		d := slots[j] - ordered[j]
		deltas[j] = d
		if d > 0 {
			inc++
			if d > maxDelta {
				maxDelta = d
			}
		}
	}
	if inc < r.q.QuorumSize() {
		return false
	}
	if r.cfg.FairnessBeta > 0 && maxDelta > 0 {
		sort.Ints(deltas)
		f := r.q.FSize()
		if f < len(deltas) {
			if r.cfg.FairnessBeta*float64(maxDelta) > float64(deltas[f])+1e-9 {
				return false
			}
		}
	}
	return true
}

// validateDumboNGProposal checks predicate Q_e(current-cert') strictly per Dumbo-NG Fig. 14 lines 100-102,
// verifying every QC in every incoming sMVBA proposal without cross-proposal deduplication caching.
func (r *Replica) validateDumboNGProposal(ordered []int, raw []byte) bool {
	if len(raw) == 0 || r.qcbc == nil {
		return false
	}
	var prop dumbongProposal
	if err := msgpack.Unmarshal(raw, &prop); err != nil || len(prop.Certs) != r.n {
		return false
	}
	slots := make([]int, r.n)
	for j := 0; j < r.n; j++ {
		slots[j] = prop.Certs[j].Slot
	}
	if !r.validateQCProgressVector(ordered, slots) {
		return false
	}

	for j := 0; j < r.n; j++ {
		c := prop.Certs[j]
		if c.Slot == 0 {
			if len(c.Digest) != 0 || c.QC != nil {
				return false
			}
			continue
		}
		if len(c.Digest) != sha256.Size || c.QC == nil {
			return false
		}
		if !r.qcbc.VerifySlotQC(int64(r.members[j]), c.Slot, c.Digest, c.QC) {
			return false
		}
	}
	return true
}

func (r *Replica) isBenchLoopback() bool {
	r.mu.Lock()
	bm := r.benchmarkMode
	r.mu.Unlock()
	return bm && r.isLoopbackCluster()
}

func (r *Replica) maxQCPipelineLead() int {
	if r.isBenchLoopback() {
		if r.cfg != nil && r.cfg.MaxBatchSize >= 10000 {
			return 4
		}
		lead := 3 * r.cfg.NGPipelineDepth
		if lead < 6 {
			lead = 6
		}
		return lead
	}
	return r.slidingSlotWindow()
}

func (r *Replica) qcPruneKeepWindow() int {
	if r.isBenchLoopback() {
		if r.cfg != nil && r.cfg.MaxBatchSize >= 10000 {
			return 4
		}
		return 8
	}
	return r.slidingSlotWindow()
}

func (r *Replica) waitQCBroadcastPipelineWindow(slot int) bool {
	maxLead := r.maxQCPipelineLead()
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	for (slot - r.qcOrderedSelf) > maxLead {
		if r.ctx.Err() != nil {
			return false
		}
		r.ngCond.Wait()
	}
	return true
}

func (r *Replica) waitNextQCBroadcastBatch() ([][]byte, int, bool, bool) {
	grace := r.serialIdleCarrierGrace()
	for {
		if r.ctx.Err() != nil {
			return nil, 0, false, false
		}
		if batch, reqSize, hasTx := r.queue.TryPopBatch(); hasTx {
			return batch, reqSize, true, true
		}
		if r.qcbc.NeedsIdleCarrierSlot() {
			timer := time.NewTimer(grace)
			select {
			case <-r.queue.NotifyChan():
				timer.Stop()
				if batch, reqSize, hasTx := r.queue.TryPopBatch(); hasTx {
					return batch, reqSize, true, true
				}
			case <-timer.C:
				if batch, reqSize, hasTx := r.queue.TryPopBatch(); hasTx {
					return batch, reqSize, true, true
				}
				if r.qcbc.NeedsIdleCarrierSlot() {
					return [][]byte{}, 0, false, true
				}
			case <-r.ctx.Done():
				timer.Stop()
				return nil, 0, false, false
			}
			continue
		}

		select {
		case <-r.queue.NotifyChan():
		case <-r.qcbc.WakeChan():
		case <-r.ctx.Done():
			return nil, 0, false, false
		}
	}
}

// runQCBroadcaster continuously drains RequestQueue into multi-shot QC-chained broadcast slots s = 1, 2, ...
// Shared by Dumbo-NG (consensus = 21) and JUMBO (consensus = 22).
func (r *Replica) runQCBroadcaster() {
	defer close(r.ngBroadcasterDone)

	for slot := 1; ; slot++ {
		if !r.waitQCBroadcastPipelineWindow(slot) {
			return
		}
		batch, reqSize, hasTx, ok := r.waitNextQCBroadcastBatch()
		if !ok {
			return
		}
		data, err := message.SerializeBatch(batch)
		if err != nil {
			r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] QC-BC serialize batch failed: %v", r.id, err))
			slot--
			continue
		}

		tSlot0 := utils.MakeTimestamp()
		if hasTx {
			r.ngMu.Lock()
			if reqSize > 0 {
				r.ngLastReqSize = reqSize
			}
			r.ngSelfSlotStartMs[slot] = tSlot0
			r.ngMu.Unlock()
		}

		if err := r.qcbc.BroadcastSlotAndWait(r.ctx, slot, data); err != nil {
			return
		}
		if hasTx {
			if dur := utils.MakeTimestamp() - tSlot0; dur >= 0 {
				r.ngMu.Lock()
				r.ngLastSelfBroadcastMs = dur
				r.ngMu.Unlock()
			}
		}
	}
}

func (r *Replica) commitQCBroadcastEpoch(
	protoLabel string,
	ep int,
	t1 int64,
	ordered []int,
	decidedCerts []qcbroadcast.SlotCert,
) ([]int, bool) {
	newOrdered := make([]int, r.n)
	var targets []slotTarget
	for j := 0; j < r.n && j < len(decidedCerts); j++ {
		newOrdered[j] = decidedCerts[j].Slot
		if decidedCerts[j].Slot > 0 && len(decidedCerts[j].Digest) == sha256.Size {
			r.qcbc.RegisterCommittedCert(int64(r.members[j]), decidedCerts[j])
		}
		for s := ordered[j] + 1; s <= newOrdered[j]; s++ {
			targets = append(targets, slotTarget{sender: int64(r.members[j]), slot: s})
		}
	}

	payloads := make([][]byte, len(targets))
	if len(targets) == 1 {
		p, err := r.qcbc.WaitOrPullPayload(r.ctx, targets[0].sender, targets[0].slot)
		if err != nil {
			return nil, false
		}
		payloads[0] = p
	} else if len(targets) > 1 {
		var pullWG sync.WaitGroup
		var pullErr error
		var errOnce sync.Once
		for idx, tgt := range targets {
			i, target := idx, tgt
			pullWG.Add(1)
			go func() {
				defer pullWG.Done()
				p, err := r.qcbc.WaitOrPullPayload(r.ctx, target.sender, target.slot)
				if err != nil {
					errOnce.Do(func() { pullErr = err })
					return
				}
				payloads[i] = p
			}()
		}
		pullWG.Wait()
		if pullErr != nil {
			return nil, false
		}
	}

	var requests [][]byte
	var sampleReqSize int
	totalTxs := 0
	nonEmptySlots := 0
	r.mu.Lock()
	benchMode := r.benchmarkMode
	r.mu.Unlock()
	for _, raw := range payloads {
		if unpacked, err := message.DeserializeBatch(raw); err == nil {
			if len(unpacked) > 0 {
				nonEmptySlots++
				if sampleReqSize == 0 {
					sampleReqSize = len(unpacked[0])
				}
			}
			totalTxs += len(unpacked)
			if !benchMode {
				requests = append(requests, unpacked...)
			}
		}
	}
	if benchMode {
		payloads = nil
	}
	if sampleReqSize == 0 {
		r.ngMu.Lock()
		sampleReqSize = r.ngLastReqSize
		r.ngMu.Unlock()
	}

	t2 := utils.MakeTimestamp()
	totalSlots := len(targets)

	selfIdx := r.selfMemberIdx()
	var prevSelfSlot, newSelfSlot int
	if selfIdx >= 0 && selfIdx < len(ordered) && selfIdx < len(newOrdered) {
		prevSelfSlot = ordered[selfIdx]
		newSelfSlot = newOrdered[selfIdx]
	}

	r.ngMu.Lock()
	if newSelfSlot > r.qcOrderedSelf {
		r.qcOrderedSelf = newSelfSlot
		r.ngCond.Broadcast()
	}
	r.ngMu.Unlock()

	e2eLatency := t2 - t1
	var cycleDur, selfBcastDur int64
	if totalSlots > 0 {
		e2eLatency, cycleDur, selfBcastDur = r.consumeNGSlotTimings(prevSelfSlot, newSelfSlot, t1, t2)
	}

	outcome := &EpochOutcome{
		Epoch:         ep,
		DecidedVector: utils.CopyIntSlice(newOrdered),
		OutputSize:    totalSlots,
		Payloads:      payloads,
		Requests:      requests,
		LatencyMs:     e2eLatency,
	}

	if totalTxs > 0 {
		r.committedEpochs.Add(1)
		orderDur := t2 - t1
		if orderDur < 0 {
			orderDur = 0
		}
		if r.consensusType == JUMBO {
			pdDur, smvbaDur, _, _ := r.dumbomvba.GetEpochTimings(ep)
			if pdDur < 0 {
				pdDur = 0
			}
			if smvbaDur < 0 {
				smvbaDur = 0
			}
			if pdDur > orderDur {
				pdDur = orderDur
			}
			if pdDur+smvbaDur > orderDur {
				smvbaDur = orderDur - pdDur
			}
			rcTotalDur := orderDur - pdDur - smvbaDur
			r.log.Print(true, logging.BreakdownLog,
				fmt.Sprintf("Transmission:APDB_PD:sMVBA:APDB_RC %d %d %d %d", selfBcastDur, pdDur, smvbaDur, rcTotalDur))
		} else {
			spbElecDur, _, hasTM := r.smvba.GetInstanceTimings(ep)
			if !hasTM || spbElecDur < 0 {
				spbElecDur = 0
			} else if spbElecDur > orderDur {
				spbElecDur = orderDur
			}
			voteOutDur := orderDur - spbElecDur
			r.log.Print(true, logging.BreakdownLog,
				fmt.Sprintf("Transmission:SPB_Election:Vote_Output %d %d %d", selfBcastDur, spbElecDur, voteOutDur))
		}

		if cycleDur <= 0 {
			cycleDur = 1
		}
		denomSlots := nonEmptySlots
		if denomSlots <= 0 {
			denomSlots = totalSlots
		}
		avgBatch := totalTxs / denomSlots
		if avgBatch <= 0 {
			avgBatch = 1
		}
		tput := int64(totalTxs*1000) / cycleDur
		tps := int64(r.q.QuorumSize()*avgBatch*1000) / cycleDur
		summary := fmt.Sprintf("[Replica %d] *****%s epoch %d ends with %d slots (%d txs), ordered=%v, latency %d ms, throughput %d, tps %d",
			r.id, protoLabel, ep, totalSlots, totalTxs, newOrdered, e2eLatency, tput, tps)
		log.Printf("%s", summary)
		r.log.Print(r.cfg.Verbose, logging.NormalLog, summary)
		evalLine := fmt.Sprintf("%d %d %d %d %d %d %d",
			r.q.FSize(), avgBatch, tput, tps, e2eLatency, sampleReqSize, denomSlots)
		r.log.Print(true, logging.EvaluationLog, evalLine)
	}

	r.mu.Lock()
	r.outcomes[ep] = outcome
	r.notifyOutcomeWaitersLocked(ep, outcome)
	r.mu.Unlock()

	r.qcbc.UpdateOrderedAndPrune(decidedCerts, r.qcPruneKeepWindow())
	return newOrdered, true
}

// runDumboNGOrderer continuously executes sMVBA directly on n-QC progress vectors (Dumbo-NG Fig. 14).
func (r *Replica) runDumboNGOrderer() {
	defer close(r.loopDone)

	ordered := make([]int, r.n)

	for ep := 1; ; ep++ {
		if ep > KeepHistoryEpochs {
			oldE := ep - KeepHistoryEpochs
			r.clearHistory(oldE)
			r.smvba.ClearInstancesBefore(oldE + 1)
		}

		certs, ok := r.waitForQCBroadcastProposal(ordered)
		if !ok {
			return
		}

		t1 := utils.MakeTimestamp()
		r.log.Print(r.cfg.Verbose, logging.NormalLog,
			fmt.Sprintf("*************[Dumbo-NG] Starting epoch %d (ordered=%v)************", ep, ordered))
		rawProp, err := msgpack.Marshal(dumbongProposal{Certs: certs})
		if err != nil {
			return
		}

		orderedSnap := utils.CopyIntSlice(ordered)
		decidedRaw, err := r.smvba.ProposeAndWait(r.ctx, ep, rawProp, func(val []byte) bool {
			return r.validateDumboNGProposal(orderedSnap, val)
		})
		if err != nil {
			return
		}

		var decidedProp dumbongProposal
		if err := msgpack.Unmarshal(decidedRaw, &decidedProp); err != nil || len(decidedProp.Certs) != r.n {
			return
		}

		newOrdered, ok := r.commitQCBroadcastEpoch("Dumbo-NG", ep, t1, ordered, decidedProp.Certs)
		if !ok {
			return
		}
		ordered = newOrdered
	}
}
