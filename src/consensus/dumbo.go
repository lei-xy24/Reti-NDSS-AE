package consensus

import (
	"fmt"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/utils"

	"github.com/vmihailenco/msgpack"
)

type dumboIndicator struct {
	QCs []*bls.QC
}

func (r *Replica) validateDumboProposal(ep int, raw []byte) bool {
	if r.prbc == nil || len(raw) == 0 {
		return false
	}
	var ind dumboIndicator
	if err := msgpack.Unmarshal(raw, &ind); err != nil {
		return false
	}
	return r.prbc.ValidateIndicator(ep, ind.QCs)
}

// runDumboEpoch executes one complete epoch of Dumbo Atomic Broadcast (CCS '20 Alg. 3 + §8.1):
//   1. Encrypt randomly sampled batch `x_i := TPKE.Enc(PK, proposed)` under Baek-Zheng (f+1, n) TPKE.
//   2. Input ciphertext `x_i` into PRBC_{<ep, i>}, wait for n - f PRBC Finishes, and agree on W_bar via CKPS01 MVBA.
//   3. Wait for ECRBC deliveries of all selected ciphertexts {C_j}_{j in S}.
//   4. Multicast DEC(ep, j, i, e_{j,i}), verify f + 1 decryption shares per j in S, and decode y_j := TPKE.Dec(...).
//   5. Output `block_ep := sort(Dedup(U_{j in S} y_j))` and update `buf := buf - block_ep`.
func (r *Replica) runDumboEpoch(ep int, plainData []byte, pickedIDs []uint64, batchSize int, reqSize int) bool {
	t1 := utils.MakeTimestamp()

	const keepControlEpochs = 64
	if ep > KeepHistoryEpochs {
		oldE := ep - KeepHistoryEpochs
		r.clearHistory(oldE)
		r.broadcaster.ClearEpoch(oldE)
	}
	if ep > keepControlEpochs {
		oldCtrl := ep - keepControlEpochs
		r.prbc.ClearEpoch(oldCtrl)
		r.ckps.ClearEpoch(oldCtrl)
		r.tpke.ClearEpoch(oldCtrl)
	}

	cipherData, err := r.crypto.BLS().TPKEEncrypt(plainData)
	if err != nil {
		r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] Dumbo TPKEEncrypt failed at epoch %d: %v", r.id, ep, err))
		return false
	}
	tEncDone := utils.MakeTimestamp()
	encDur := tEncDone - t1
	if encDur < 0 {
		encDur = 0
	}

	epochIDs := r.epochInstanceIDs(ep)
	r.broadcaster.SetEpoch(ep)

	myIns := r.iid + r.n*ep
	r.broadcaster.Start(ep, myIns, cipherData)

	// Dumbo Alg. 3 lines 8-9: wait for n - f PRBC Finish certificates.
	qcs, err := r.prbc.WaitQuorumFinishes(r.ctx, ep)
	if err != nil {
		return false
	}
	tPRBC := utils.MakeTimestamp()

	rawW, err := msgpack.Marshal(dumboIndicator{QCs: qcs})
	if err != nil {
		return false
	}

	// Dumbo Alg. 3 line 10: agree on W_bar via CKPS01 MVBA.
	decidedRaw, err := r.ckps.ProposeAndWait(r.ctx, ep, rawW)
	if err != nil {
		return false
	}

	var decidedInd dumboIndicator
	if err := msgpack.Unmarshal(decidedRaw, &decidedInd); err != nil || len(decidedInd.QCs) != r.n {
		return false
	}

	decidedVec := make([]int, r.n)
	for i := 0; i < r.n; i++ {
		if decidedInd.QCs[i] != nil {
			decidedVec[i] = 1
		}
	}

	// Dumbo Alg. 3 line 12: wait for all selected PRBC underlying ECRBC ciphertext payloads.
	if !r.waitForSelectedRBCs(ep, epochIDs, decidedVec) {
		return false
	}
	tACSDone := utils.MakeTimestamp()

	// Dumbo §8.1 Step 3: multicast DEC(ep, j, i, e_j) and threshold-decrypt each C_j for j in S.
	selectedCTs := make(map[int][]byte, r.n)
	for i := 0; i < len(decidedVec) && i < len(epochIDs); i++ {
		if decidedVec[i] == 1 {
			selectedCTs[i] = r.broadcaster.QueryReq(epochIDs[i])
		}
	}
	decryptedByIdx, err := r.tpke.DecryptSelected(r.ctx, ep, selectedCTs)
	if err != nil {
		return false
	}

	_, totalTxs, tEnd := r.finalizeSerialOutcome(ep, decidedVec, decryptedByIdx, pickedIDs, true, t1, batchSize, reqSize)
	if totalTxs > 0 {
		prbcDur := tPRBC - tEncDone
		if prbcDur < 0 {
			prbcDur = 0
		}
		_, commitDoneMs, hasTM := r.ckps.GetEpochTimings(ep)
		cbcCommitDur := int64(0)
		abaDur := tACSDone - tPRBC
		if hasTM && commitDoneMs >= tPRBC {
			cbcCommitDur = commitDoneMs - tPRBC
			abaDur = tACSDone - commitDoneMs
		}
		if abaDur < 0 {
			abaDur = 0
		}
		decPostDur := tEnd - tACSDone
		if decPostDur < 0 {
			decPostDur = 0
		}
		tpkeDur := encDur + decPostDur
		r.log.Print(true, logging.BreakdownLog,
			fmt.Sprintf("PRBC:CBC_CommitRBC:ABA:TPKE %d %d %d %d", prbcDur, cbcCommitDur, abaDur, tpkeDur))
	}
	return true
}
