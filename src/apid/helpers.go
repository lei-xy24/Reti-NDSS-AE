package apid

import (
	"bftlib/src/message"
	"sort"
)

const (
	minRetiKeepRecoverySteps = 32
	maxRetiKeepRecoverySteps = 512
	maxRetiRetainedHelpBytes = int64(1536) * 1024 * 1024
)

type dispersedSlot struct {
	val  []byte
	root []byte
	sig  []byte
}

type unicastForward struct {
	dest int64
	msg  message.APIDMessage
}

type pendingEchoSigBatch struct {
	roots [][]byte
	sigs  [][]byte
}

func sumDispersedSlotBytes(slots []*dispersedSlot) int64 {
	var total int64
	for _, ds := range slots {
		if ds != nil {
			total += int64(len(ds.val))
		}
	}
	return total
}

func extractEquivProofLocked(slot int, m map[string][]byte) *message.APIDEquivProof {
	if len(m) < 2 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sig1 := make([]byte, len(m[keys[0]]))
	copy(sig1, m[keys[0]])
	sig2 := make([]byte, len(m[keys[1]]))
	copy(sig2, m[keys[1]])
	return &message.APIDEquivProof{
		Slot:    slot,
		Digest1: []byte(keys[0]),
		Sig1:    sig1,
		Digest2: []byte(keys[1]),
		Sig2:    sig2,
	}
}

func capImmutableBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return b[:len(b):len(b)]
}

func shareImmutableBytes2D(in [][]byte) [][]byte {
	if in == nil {
		return nil
	}
	out := make([][]byte, len(in))
	for i, b := range in {
		if b != nil {
			out[i] = b[:len(b):len(b)]
		}
	}
	return out
}

func slotsMatchImmutableVals(slots []*dispersedSlot, vals [][]byte) bool {
	if len(slots) == 0 || len(slots) != len(vals) {
		return false
	}
	for i, ds := range slots {
		if ds == nil || len(ds.val) != len(vals[i]) {
			return false
		}
		if len(ds.val) > 0 && &ds.val[0] != &vals[i][0] {
			return false
		}
	}
	return true
}
