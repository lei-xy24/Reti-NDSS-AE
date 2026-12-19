package consensus

import (
	"crypto/sha256"
	"fmt"
	"bftlib/src/broadcast/qcbroadcast"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/utils"

	"github.com/vmihailenco/msgpack"
)

// jumboCompressedProposal encodes n broadcast progresses with cross-QC multi-signature compression
// (JUMBO Section V Fig. 13): all progressed chains' BLS QCs are summed into ONE single 48-byte G1 AggSig!
type jumboCompressedProposal struct {
	Slots   []int
	Digests [][]byte
	Bitmaps [][]byte
	AggSig  []byte
}

func (r *Replica) buildJUMBOCompressedProposal(ordered []int, certs []qcbroadcast.SlotCert) ([]byte, error) {
	slots := make([]int, r.n)
	digests := make([][]byte, r.n)
	qcs := make([]*bls.QC, r.n)

	for j := 0; j < r.n; j++ {
		slots[j] = certs[j].Slot
		if certs[j].Slot > ordered[j] {
			digests[j] = utils.CopyBytes(certs[j].Digest)
			qcs[j] = certs[j].QC
		}
	}

	bitmaps, aggSig, err := bls.AggregateMultiQC(qcs)
	if err != nil {
		return nil, err
	}
	return msgpack.Marshal(jumboCompressedProposal{
		Slots:   slots,
		Digests: digests,
		Bitmaps: bitmaps,
		AggSig:  aggSig,
	})
}

func (r *Replica) validateJUMBOProposal(ordered []int, raw []byte) bool {
	if len(raw) == 0 || r.crypto == nil || r.crypto.BLS() == nil {
		return false
	}
	var prop jumboCompressedProposal
	if err := msgpack.Unmarshal(raw, &prop); err != nil {
		return false
	}
	if len(prop.Slots) != r.n || len(prop.Digests) != r.n || len(prop.Bitmaps) != r.n {
		return false
	}
	if !r.validateQCProgressVector(ordered, prop.Slots) {
		return false
	}

	msgs := make([][]byte, r.n)
	for j := 0; j < r.n; j++ {
		if prop.Slots[j] == ordered[j] {
			if len(prop.Digests[j]) != 0 || len(prop.Bitmaps[j]) != 0 {
				return false
			}
			continue
		}
		if len(prop.Digests[j]) != sha256.Size || len(prop.Bitmaps[j]) == 0 {
			return false
		}
		msgs[j] = bls.FormatQCBroadcastMsg(int64(r.members[j]), prop.Slots[j], prop.Digests[j])
	}

	return r.crypto.BLS().VerifyMultiQC(msgs, r.q.QuorumSize(), prop.Bitmaps, prop.AggSig)
}

// runJUMBOOrderer executes JUMBO's O(n^2) block agreement pipeline (JUMBO Section VI Fig. 14-15):
//   1. Wait for >= n-f broadcast chains to advance beyond ordered.
//   2. Compress all progressed QCs into a single 48-byte G1 element + n-bit bitmaps (Fig. 13).
//   3. Agree on a valid compressed vector via Dumbo-MVBA (APDB.PD -> sMVBA on 90B Lock -> APDB.RC).
//   4. Fetch any missing batch payloads via adaptive RS+Merkle Pull and output linearized block.
func (r *Replica) runJUMBOOrderer() {
	defer close(r.loopDone)

	ordered := make([]int, r.n)

	for ep := 1; ; ep++ {
		if ep > KeepHistoryEpochs {
			oldE := ep - KeepHistoryEpochs
			r.clearHistory(oldE)
			r.dumbomvba.ClearEpoch(oldE)
		}

		certs, ok := r.waitForQCBroadcastProposal(ordered)
		if !ok {
			return
		}

		t1 := utils.MakeTimestamp()
		r.log.Print(r.cfg.Verbose, logging.NormalLog,
			fmt.Sprintf("*************[JUMBO] Starting epoch %d (ordered=%v)************", ep, ordered))
		rawProp, err := r.buildJUMBOCompressedProposal(ordered, certs)
		if err != nil {
			return
		}

		orderedSnap := utils.CopyIntSlice(ordered)
		decidedRaw, err := r.dumbomvba.ProposeAndWait(r.ctx, ep, rawProp, func(val []byte) bool {
			return r.validateJUMBOProposal(orderedSnap, val)
		})
		if err != nil {
			return
		}

		var decidedProp jumboCompressedProposal
		if err := msgpack.Unmarshal(decidedRaw, &decidedProp); err != nil || len(decidedProp.Slots) != r.n {
			return
		}

		decidedCerts := make([]qcbroadcast.SlotCert, r.n)
		for j := 0; j < r.n; j++ {
			decidedCerts[j] = qcbroadcast.SlotCert{
				Slot:   decidedProp.Slots[j],
				Digest: decidedProp.Digests[j],
			}
		}

		newOrdered, ok := r.commitQCBroadcastEpoch("JUMBO", ep, t1, ordered, decidedCerts)
		if !ok {
			return
		}
		ordered = newOrdered
	}
}
