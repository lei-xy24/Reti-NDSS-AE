package consensus

import (
	"fmt"
	"bftlib/src/logging"
	"bftlib/src/utils"
)

// runProtoConstEpoch executes one complete epoch of FIN (Signature-Free Constant-Time ACS as Atomic Broadcast, Paper Figure 5),
// removing committed transactions from the local buffer only upon decision so unselected proposals are preserved.
func (r *Replica) runProtoConstEpoch(ep int, data []byte, pickedIDs []uint64, batchSize int, reqSize int) bool {
	t1 := utils.MakeTimestamp()

	const keepControlEpochs = 64
	if ep > KeepHistoryEpochs {
		oldE := ep - KeepHistoryEpochs
		r.clearHistory(oldE)
		r.broadcaster.ClearEpoch(oldE)
	}
	if ep > keepControlEpochs {
		oldCtrl := ep - keepControlEpochs
		r.mvba.ClearEpoch(oldCtrl)
	}

	epochIDs := r.epochInstanceIDs(ep)
	r.mvba.InitForEpoch(ep, epochIDs, t1)
	r.broadcaster.SetEpoch(ep)

	// Push any early peer ECRBC deliveries that arrived before local epoch start.
	r.mu.Lock()
	earlyVec := r.deliveredVecLocked(ep)
	r.mu.Unlock()
	r.mvba.UpdateDelivered(ep, earlyVec)

	myIns := r.iid + r.n*ep
	r.broadcaster.Start(ep, myIns, data)

	// Paper Figure 5 lines 05-07: wait for n-f ECRBC deliveries, then mvba-propose(W_i).
	wInit, ok := r.waitForQuorumRBCs(ep)
	if !ok {
		return false
	}
	r.mvba.UpdateDelivered(ep, wInit)
	r.mvba.StartMVBA(myIns, ep, wInit)

	// Paper Figure 5 line 08: wait for MVBA decision W_k.
	decidedVec, err := r.mvba.WaitDecide(r.ctx, ep)
	if err != nil {
		return false
	}

	// Paper Figure 5 lines 09-12: wait until all ECRBC_j with W_k[j] == 1 have r-delivered.
	if !r.waitForSelectedRBCs(ep, epochIDs, decidedVec) {
		return false
	}

	plainByIdx := make(map[int][]byte, r.n)
	for i := 0; i < len(decidedVec) && i < len(epochIDs); i++ {
		if decidedVec[i] == 1 {
			plainByIdx[i] = r.broadcaster.QueryReq(epochIDs[i])
		}
	}

	_, totalTxs, tEnd := r.finalizeSerialOutcome(ep, decidedVec, plainByIdx, pickedIDs, false, t1, batchSize, reqSize)
	if totalTxs > 0 {
		if rt1, rt3, rt2, ok := r.mvba.GetEpochTimings(ep); ok {
			base := t1
			if rt1 > 0 {
				base = rt1
			}
			rbc1Dur := rt3 - base
			if rbc1Dur < 0 {
				rbc1Dur = 0
			}
			rbc2End := rt2
			if rbc2End < rt3 {
				rbc2End = rt3
			}
			rbc2Dur := rbc2End - rt3
			rabaDur := tEnd - rbc2End
			if rabaDur < 0 {
				rabaDur = 0
			}
			r.log.Print(true, logging.BreakdownLog, fmt.Sprintf("RBC1:RBC2:RABA %d %d %d", rbc1Dur, rbc2Dur, rabaDur))
		}
	}
	return true
}
