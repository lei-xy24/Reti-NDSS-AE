package consensus

import (
	"crypto/sha256"
	"fmt"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/utils"
	"sync"

	"github.com/vmihailenco/msgpack"
)

const sdumboDataDomain = "SDUMBO-DATA-PB"

type sdumboFinalCert struct {
	Hash []byte
	QC   *bls.QC
}

type sdumboProposal struct {
	Hashes [][]byte
	QCs    []*bls.QC
}

func (r *Replica) onSDumboDataFinal(ep int, sender int64, valHash []byte, _ []byte, qc *bls.QC) {
	if ep <= 0 || qc == nil || len(valHash) != sha256.Size {
		return
	}
	idx := -1
	for i, m := range r.members {
		if int64(m) == sender {
			idx = i
			break
		}
	}
	if idx < 0 || idx >= r.n {
		return
	}

	wokePeer := false
	r.mu.Lock()
	if r.minActiveEpoch > 0 && ep < r.minActiveEpoch {
		r.mu.Unlock()
		return
	}
	if r.sdumboFinals[ep] == nil {
		r.sdumboFinals[ep] = make(map[int]*sdumboFinalCert, r.n)
	}
	if _, exists := r.sdumboFinals[ep][idx]; !exists {
		hCopy := make([]byte, len(valHash))
		copy(hCopy, valHash)
		r.sdumboFinals[ep][idx] = &sdumboFinalCert{
			Hash: hCopy,
			QC:   qc.Clone(),
		}
		if ep > r.serialMaxPeerEpoch {
			r.serialMaxPeerEpoch = ep
			wokePeer = true
		}
		r.rbcCond.Broadcast()
	}
	r.mu.Unlock()

	if wokePeer && r.serialPeerWakeCh != nil {
		select {
		case r.serialPeerWakeCh <- struct{}{}:
		default:
		}
	}
}

func (r *Replica) waitForSDumboQuorumFinals(ep int) (sdumboProposal, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.sdumboFinals[ep]) < r.q.QuorumSize() {
		if r.ctx.Err() != nil {
			return sdumboProposal{}, false
		}
		r.rbcCond.Wait()
	}
	prop := sdumboProposal{
		Hashes: make([][]byte, r.n),
		QCs:    make([]*bls.QC, r.n),
	}
	for idx, cert := range r.sdumboFinals[ep] {
		if idx >= 0 && idx < r.n {
			hCopy := make([]byte, len(cert.Hash))
			copy(hCopy, cert.Hash)
			prop.Hashes[idx] = hCopy
			prop.QCs[idx] = cert.QC.Clone()
		}
	}
	return prop, true
}

func (r *Replica) validateSDumboProposal(ep int, raw []byte) bool {
	if len(raw) == 0 || r.sdumboPB == nil {
		return false
	}
	var prop sdumboProposal
	if err := msgpack.Unmarshal(raw, &prop); err != nil {
		return false
	}
	if len(prop.Hashes) != r.n || len(prop.QCs) != r.n {
		return false
	}
	validCount := 0
	for idx := 0; idx < r.n; idx++ {
		hasH := len(prop.Hashes[idx]) > 0
		hasQ := prop.QCs[idx] != nil
		if !hasH && !hasQ {
			continue
		}
		if len(prop.Hashes[idx]) != sha256.Size || prop.QCs[idx] == nil {
			return false
		}
		// sDumbo Section VI (p. 12): verify every signature in every QC without optimistic skipping or caching.
		if !r.sdumboPB.VerifyQC(ep, int64(r.members[idx]), prop.Hashes[idx], prop.QCs[idx]) {
			return false
		}
		validCount++
	}
	return validCount >= r.q.QuorumSize()
}

// runSDumboEpoch executes Speeding Dumbo Atomic Broadcast (NDSS '22 Alg. 1 + Appendix A):
//   1. Encrypt randomly sampled batch `x_i := TPKE.Enc(PK, proposed)` under Baek-Zheng (f+1, n) TPKE.
//   2. Input ciphertext `x_i` to PB[<ep, i>], multicast Final(ep, h_i, sigma_i), and agree on W_bar via sMVBA[ep].
//   3. Recover any missing selected ciphertexts {C_j}_{j in S} via RS+Merkle CallHelp/Help.
//   4. Multicast DEC(ep, j, i, e_{j,i}), verify f + 1 decryption shares per j in S, and decode y_j := TPKE.Dec(...).
//   5. Output `block_ep := Dedup(sort(U_{j in S} y_j))` and update `buf := buf - block_ep`.
func (r *Replica) runSDumboEpoch(ep int, plainData []byte, pickedIDs []uint64, batchSize int, reqSize int) bool {
	t1 := utils.MakeTimestamp()

	const keepControlEpochs = 64
	if ep > KeepHistoryEpochs {
		oldE := ep - KeepHistoryEpochs
		r.clearHistory(oldE)
		r.sdumboPB.ClearEpoch(oldE)
	}
	if ep > keepControlEpochs {
		oldCtrl := ep - keepControlEpochs
		r.smvba.ClearInstancesBefore(oldCtrl + 1)
		r.tpke.ClearEpoch(oldCtrl)
	}

	cipherData, err := r.crypto.BLS().TPKEEncrypt(plainData)
	if err != nil {
		r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] sDumbo TPKEEncrypt failed at epoch %d: %v", r.id, ep, err))
		return false
	}
	tEncDone := utils.MakeTimestamp()
	encDur := tEncDone - t1
	if encDur < 0 {
		encDur = 0
	}

	// Launch own ciphertext PB + Final multicast concurrently so fast peer Finals are never blocked.
	go func(epoch int, payload []byte) {
		valHash, qc, err := r.sdumboPB.Propose(r.ctx, epoch, payload, nil)
		if err == nil && qc != nil {
			r.sdumboPB.MulticastFinal(epoch, false, nil, valHash, qc)
		}
	}(ep, cipherData)

	prop, ok := r.waitForSDumboQuorumFinals(ep)
	if !ok {
		return false
	}
	tPB := utils.MakeTimestamp()
	rawW, err := msgpack.Marshal(prop)
	if err != nil {
		return false
	}

	decidedRaw, err := r.smvba.ProposeAndWait(r.ctx, ep, rawW, func(val []byte) bool {
		return r.validateSDumboProposal(ep, val)
	})
	if err != nil {
		return false
	}

	var decidedProp sdumboProposal
	if err := msgpack.Unmarshal(decidedRaw, &decidedProp); err != nil || len(decidedProp.Hashes) != r.n {
		return false
	}

	type selItem struct {
		idx    int
		sender int64
		hash   []byte
	}
	var selected []selItem
	decidedVec := make([]int, r.n)
	for idx := 0; idx < r.n; idx++ {
		if len(decidedProp.Hashes[idx]) == sha256.Size && decidedProp.QCs[idx] != nil {
			decidedVec[idx] = 1
			selected = append(selected, selItem{
				idx:    idx,
				sender: int64(r.members[idx]),
				hash:   decidedProp.Hashes[idx],
			})
		}
	}

	cipherPayloads := make([][]byte, len(selected))
	var pullWG sync.WaitGroup
	var pullErr error
	var errOnce sync.Once
	for k, sel := range selected {
		pos, item := k, sel
		pullWG.Add(1)
		go func() {
			defer pullWG.Done()
			p, err := r.sdumboPB.WaitOrPullValue(r.ctx, ep, item.sender, item.hash)
			if err != nil {
				errOnce.Do(func() { pullErr = err })
				return
			}
			cipherPayloads[pos] = p
		}()
	}
	pullWG.Wait()
	if pullErr != nil {
		return false
	}
	tACSDone := utils.MakeTimestamp()

	selectedCTs := make(map[int][]byte, len(selected))
	for k, sel := range selected {
		selectedCTs[sel.idx] = cipherPayloads[k]
	}
	decryptedByIdx, err := r.tpke.DecryptSelected(r.ctx, ep, selectedCTs)
	if err != nil {
		return false
	}

	_, totalTxs, t2 := r.finalizeSerialOutcome(ep, decidedVec, decryptedByIdx, pickedIDs, true, t1, batchSize, reqSize)
	if totalTxs > 0 {
		pbDur := tPB - tEncDone
		if pbDur < 0 {
			pbDur = 0
		}
		postPB := tACSDone - tPB
		if postPB < 0 {
			postPB = 0
		}
		spbElecDur, _, hasTM := r.smvba.GetInstanceTimings(ep)
		if !hasTM {
			spbElecDur = 0
		} else if spbElecDur > postPB {
			spbElecDur = postPB
		}
		voteOutDur := postPB - spbElecDur
		decPostDur := t2 - tACSDone
		if decPostDur < 0 {
			decPostDur = 0
		}
		tpkeDur := encDur + decPostDur
		r.log.Print(true, logging.BreakdownLog,
			fmt.Sprintf("PB:SPB_Election:Vote_Output:TPKE %d %d %d %d", pbDur, spbElecDur, voteOutDur, tpkeDur))
	}
	return true
}
