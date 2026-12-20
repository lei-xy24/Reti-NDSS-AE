package consensus

import (
	"fmt"
	"log"
	"math"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/utils"
	"sort"
	"sync"
	"time"
)

const KeepHistorySlots = 20

type slotTarget struct {
	sender int64
	slot   int
}

func (r *Replica) onWBRBCProgress(current []int) {
	if r.avwbrbc != nil {
		r.avwbrbc.UpdateCurrentProgress(current)
	}
	r.ngMu.Lock()
	if len(r.ngCurrent) < len(current) {
		grown := make([]int, len(current))
		copy(grown, r.ngCurrent)
		r.ngCurrent = grown
	}
	for i, v := range current {
		if v > r.ngCurrent[i] {
			r.ngCurrent[i] = v
		}
	}
	r.ngCond.Broadcast()
	r.ngMu.Unlock()
}

// buildFINNGProposalLocked checks whether at least n - f broadcasts have progressed beyond ordered.
// When fairnessBeta > 0, it caps fast components to floor(delta_{(f+1)} / fairnessBeta) so honest proposals always satisfy Q_e.
func (r *Replica) buildFINNGProposalLocked(ordered []int) ([]int, bool) {
	if len(r.ngCurrent) < r.n || len(ordered) < r.n {
		return nil, false
	}
	deltas := make([]int, r.n)
	inc := 0
	for i := 0; i < r.n; i++ {
		if r.ngCurrent[i] < ordered[i] {
			return nil, false
		}
		d := r.ngCurrent[i] - ordered[i]
		deltas[i] = d
		if d > 0 {
			inc++
		}
	}
	if inc < r.q.QuorumSize() {
		return nil, false
	}

	prop := make([]int, r.n)
	copy(prop, r.ngCurrent[:r.n])

	if r.cfg.FairnessBeta > 0 {
		sorted := utils.CopyIntSlice(deltas)
		sort.Ints(sorted)
		f := r.q.FSize()
		if f < len(sorted) {
			maxAllowed := int(math.Floor(float64(sorted[f])/r.cfg.FairnessBeta + 1e-9))
			if maxAllowed < 1 {
				maxAllowed = 1
			}
			for i := 0; i < r.n; i++ {
				if prop[i]-ordered[i] > maxAllowed {
					prop[i] = ordered[i] + maxAllowed
				}
			}
		}
	}
	return prop, true
}

func (r *Replica) waitForFINNGProposal(ordered []int) ([]int, bool) {
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	for {
		if r.ctx.Err() != nil {
			return nil, false
		}
		if prop, ok := r.buildFINNGProposalLocked(ordered); ok {
			return prop, true
		}
		r.ngCond.Wait()
	}
}

func (r *Replica) waitFINNGPipelineWindow(slot int) bool {
	maxLead := r.slidingSlotWindow()
	r.ngMu.Lock()
	defer r.ngMu.Unlock()
	for (slot - r.finngOrderedSelf) > maxLead {
		if r.ctx.Err() != nil {
			return false
		}
		r.ngCond.Wait()
	}
	return true
}

func (r *Replica) waitNextFINNGBatch() ([][]byte, int, bool, bool) {
	grace := r.serialIdleCarrierGrace()
	for {
		if r.ctx.Err() != nil {
			return nil, 0, false, false
		}
		if batch, reqSize, hasTx := r.queue.TryPopBatch(); hasTx {
			return batch, reqSize, true, true
		}
		if r.wbrbc.NeedsIdleCarrierSlot() {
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
				if r.wbrbc.NeedsIdleCarrierSlot() {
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
		case <-r.wbrbc.WakeChan():
		case <-r.ctx.Done():
			return nil, 0, false, false
		}
	}
}

// runFINNGBroadcaster continuously drains RequestQueue into sequential multi-shot wBRBC slots s = 1, 2, ...
// strictly one slot at a time per sender (JUMBO Sec. IV-A & Fig. 7), decoupled from MVBA block agreement.
func (r *Replica) runFINNGBroadcaster() {
	defer close(r.ngBroadcasterDone)

	for slot := 1; ; slot++ {
		if !r.waitFINNGPipelineWindow(slot) {
			return
		}
		batch, reqSize, hasTx, ok := r.waitNextFINNGBatch()
		if !ok {
			return
		}
		data, err := message.SerializeBatch(batch)
		if err != nil {
			r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] FIN-NG serialize batch failed: %v", r.id, err))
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

		if err := r.wbrbc.BroadcastSlotAndWait(r.ctx, slot, data); err != nil {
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

// runFINNGOrderer continuously executes FIN-MVBA-Q epochs to cut completed wBRBC slots into linearized blocks.
func (r *Replica) runFINNGOrderer() {
	defer close(r.loopDone)

	ordered := make([]int, r.n)

	for ep := 1; ; ep++ {
		if ep > KeepHistoryEpochs {
			oldE := ep - KeepHistoryEpochs
			r.clearHistory(oldE)
			r.finmvbaq.ClearEpoch(oldE)
		}

		prop, ok := r.waitForFINNGProposal(ordered)
		if !ok {
			return
		}

		t1 := utils.MakeTimestamp()
		r.log.Print(r.cfg.Verbose, logging.NormalLog,
			fmt.Sprintf("*************Starting FIN-NG MVBA epoch %d (ordered=%v, prop=%v)************", ep, ordered, prop))

		newOrdered, err := r.finmvbaq.ProposeAndWait(r.ctx, ep, r.iid+r.n*ep, ordered, prop)
		if err != nil {
			return
		}

		// Enumerate all committed (sender, slot) pairs in (ordered[j], newOrdered[j]] in deterministic order.
		var targets []slotTarget
		for j := 0; j < r.n && j < len(newOrdered); j++ {
			for s := ordered[j] + 1; s <= newOrdered[j]; s++ {
				targets = append(targets, slotTarget{sender: int64(r.members[j]), slot: s})
			}
		}

		payloads := make([][]byte, len(targets))
		if len(targets) == 1 {
			p, err := r.wbrbc.WaitOrPullPayload(r.ctx, targets[0].sender, targets[0].slot)
			if err != nil {
				return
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
					p, err := r.wbrbc.WaitOrPullPayload(r.ctx, target.sender, target.slot)
					if err != nil {
						errOnce.Do(func() { pullErr = err })
						return
					}
					payloads[i] = p
				}()
			}
			pullWG.Wait()
			if pullErr != nil {
				return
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
		if newSelfSlot > r.finngOrderedSelf {
			r.finngOrderedSelf = newSelfSlot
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
			_, iterStartMs, hasTM := r.finmvbaq.GetEpochTimings(ep)
			var avwDur int64
			if hasTM && iterStartMs > t1 {
				avwDur = iterStartMs - t1
				if avwDur > orderDur {
					avwDur = orderDur
				}
			}
			rabaDur := orderDur - avwDur
			r.log.Print(true, logging.BreakdownLog,
				fmt.Sprintf("Transmission:avwBRBC:RABA %d %d %d", selfBcastDur, avwDur, rabaDur))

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
			summary := fmt.Sprintf("[Replica %d] *****FIN-NG epoch %d ends with %d slots (%d txs), ordered=%v, latency %d ms, throughput %d, tps %d",
				r.id, ep, totalSlots, totalTxs, newOrdered, e2eLatency, tput, tps)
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

		ordered = utils.CopyIntSlice(newOrdered)
		r.wbrbc.SetOrdered(ordered)
		r.wbrbc.PruneCommittedSlots(ordered, KeepHistorySlots)
	}
}
