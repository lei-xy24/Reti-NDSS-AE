package ra

import "bftlib/src/message"

type optCTFragSend struct {
	dest  int64
	hash  []byte
	slots []message.RASlotFragment
}

type optCTFragReq struct {
	dest int64
	hash []byte
}

func cloneBytes2D(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i := range in {
		if in[i] != nil {
			cp := make([]byte, len(in[i]))
			copy(cp, in[i])
			out[i] = cp
		}
	}
	return out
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

func cloneRASlotsNoSig(in []message.RASlotFragment) []message.RASlotFragment {
	out := make([]message.RASlotFragment, len(in))
	for i, sl := range in {
		rCopy := make([]byte, len(sl.Root))
		copy(rCopy, sl.Root)
		var fCopy []byte
		if len(sl.Fragment) > 0 {
			fCopy = make([]byte, len(sl.Fragment))
			copy(fCopy, sl.Fragment)
		}
		out[i] = message.RASlotFragment{
			Root:     rCopy,
			Branch:   cloneBytes2D(sl.Branch),
			Fragment: fCopy,
		}
	}
	return out
}
