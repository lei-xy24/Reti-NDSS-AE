package message

import (
	"encoding/binary"
	"fmt"

	"github.com/vmihailenco/msgpack"
)

// MaxRetiBundleSlots is the unified wire and CT-RA upper bound on slots per multi-slot APID/RA bundle.
const MaxRetiBundleSlots = 65536

// RASlotFragment carries one erasure-coded slot shard, its index-bound Merkle proof, and optional dealer signature for CT-RA / Optimistic CT-RA.
type RASlotFragment struct {
	Root     []byte   `msgpack:"r"`
	Branch   [][]byte `msgpack:"b,omitempty"`
	Fragment []byte   `msgpack:"f,omitempty"`
	Sig      []byte   `msgpack:"sg,omitempty"`
}

// RAMessage encodes Bracha-RA (Reti Fig. 10) and CT-RA (Reti Fig. 5) wire messages.
type RAMessage struct {
	Mtype    TypeOfMessage    `msgpack:"t"`
	Instance int              `msgpack:"i"`
	Source   int64            `msgpack:"s"`
	Hash     []byte           `msgpack:"h,omitempty"`
	Value    []byte           `msgpack:"v,omitempty"`
	Slots    []RASlotFragment `msgpack:"sl,omitempty"`
}

func putBytes32(dst []byte, off int, b []byte) int {
	binary.BigEndian.PutUint32(dst[off:off+4], uint32(len(b)))
	off += 4
	copy(dst[off:off+len(b)], b)
	return off + len(b)
}

func getBytes32(src []byte, off int) ([]byte, int, bool) {
	if off+4 > len(src) {
		return nil, off, false
	}
	n := int(binary.BigEndian.Uint32(src[off : off+4]))
	off += 4
	if n < 0 || off+n > len(src) {
		return nil, off, false
	}
	if n == 0 {
		return nil, off, true
	}
	out := make([]byte, n)
	copy(out, src[off:off+n])
	return out, off + n, true
}

// getBytes32View returns a capacity-capped read-only sub-slice of src without copying.
// Safe for large APID_*_SEND payloads because each incoming gRPC / in-memory frame owns an independent buffer.
func getBytes32View(src []byte, off int) ([]byte, int, bool) {
	if off+4 > len(src) {
		return nil, off, false
	}
	n := int(binary.BigEndian.Uint32(src[off : off+4]))
	off += 4
	if n < 0 || off+n > len(src) {
		return nil, off, false
	}
	if n == 0 {
		return nil, off, true
	}
	return src[off : off+n : off+n], off + n, true
}

func branchWireSize(br [][]byte) int {
	sz := 4
	for _, node := range br {
		sz += 4 + len(node)
	}
	return sz
}

func putBranch(dst []byte, off int, br [][]byte) int {
	binary.BigEndian.PutUint32(dst[off:off+4], uint32(len(br)))
	off += 4
	for _, node := range br {
		off = putBytes32(dst, off, node)
	}
	return off
}

func getBranch(src []byte, off int) ([][]byte, int, bool) {
	if off+4 > len(src) {
		return nil, off, false
	}
	cnt := int(binary.BigEndian.Uint32(src[off : off+4]))
	off += 4
	if cnt < 0 || cnt > 64 {
		return nil, off, false
	}
	if cnt == 0 {
		return nil, off, true
	}
	out := make([][]byte, cnt)
	for i := 0; i < cnt; i++ {
		var ok bool
		out[i], off, ok = getBytes32(src, off)
		if !ok {
			return nil, off, false
		}
	}
	return out, off, true
}

// Serialize encodes RAMessage in a single flat binary allocation without reflection overhead.
func (m *RAMessage) Serialize() ([]byte, error) {
	total := 4 + 4 + 8 + 8 + (4 + len(m.Hash)) + (4 + len(m.Value)) + 4
	for idx := range m.Slots {
		sl := &m.Slots[idx]
		total += (4 + len(sl.Root)) + branchWireSize(sl.Branch) + (4 + len(sl.Fragment)) + (4 + len(sl.Sig))
	}
	buf := make([]byte, total)
	buf[0], buf[1], buf[2], buf[3] = 'R', 'R', 'A', 2
	off := 4
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(m.Mtype))
	off += 4
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Instance))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Source))
	off += 8
	off = putBytes32(buf, off, m.Hash)
	off = putBytes32(buf, off, m.Value)
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(m.Slots)))
	off += 4
	for idx := range m.Slots {
		sl := &m.Slots[idx]
		off = putBytes32(buf, off, sl.Root)
		off = putBranch(buf, off, sl.Branch)
		off = putBytes32(buf, off, sl.Fragment)
		off = putBytes32(buf, off, sl.Sig)
	}
	return buf, nil
}

func DeserializeRAMessage(b []byte) (RAMessage, error) {
	if len(b) >= 4 && b[0] == 'R' && b[1] == 'R' && b[2] == 'A' && (b[3] == 1 || b[3] == 2) {
		ver := b[3]
		if len(b) < 36 {
			return RAMessage{}, fmt.Errorf("truncated binary RAMessage")
		}
		var m RAMessage
		off := 4
		m.Mtype = TypeOfMessage(int32(binary.BigEndian.Uint32(b[off : off+4])))
		off += 4
		m.Instance = int(int64(binary.BigEndian.Uint64(b[off : off+8])))
		off += 8
		m.Source = int64(binary.BigEndian.Uint64(b[off : off+8]))
		off += 8
		var ok bool
		if m.Hash, off, ok = getBytes32(b, off); !ok {
			return RAMessage{}, fmt.Errorf("invalid RAMessage Hash")
		}
		if m.Value, off, ok = getBytes32(b, off); !ok {
			return RAMessage{}, fmt.Errorf("invalid RAMessage Value")
		}
		if off+4 > len(b) {
			return RAMessage{}, fmt.Errorf("invalid RAMessage Slots count")
		}
		slotCnt := int(binary.BigEndian.Uint32(b[off : off+4]))
		off += 4
		if slotCnt < 0 || slotCnt > MaxRetiBundleSlots {
			return RAMessage{}, fmt.Errorf("out-of-bounds RAMessage Slots count %d", slotCnt)
		}
		if slotCnt > 0 {
			m.Slots = make([]RASlotFragment, slotCnt)
			for i := 0; i < slotCnt; i++ {
				if m.Slots[i].Root, off, ok = getBytes32(b, off); !ok {
					return RAMessage{}, fmt.Errorf("invalid RASlotFragment Root")
				}
				if m.Slots[i].Branch, off, ok = getBranch(b, off); !ok {
					return RAMessage{}, fmt.Errorf("invalid RASlotFragment Branch")
				}
				if m.Slots[i].Fragment, off, ok = getBytes32(b, off); !ok {
					return RAMessage{}, fmt.Errorf("invalid RASlotFragment Fragment")
				}
				if ver >= 2 {
					if m.Slots[i].Sig, off, ok = getBytes32(b, off); !ok {
						return RAMessage{}, fmt.Errorf("invalid RASlotFragment Sig")
					}
				}
			}
		}
		return m, nil
	}
	var m RAMessage
	err := msgpack.Unmarshal(b, &m)
	return m, err
}

// APIDEquivProof carries two conflicting valid signatures from the same APID sender on the same instance/slot.
type APIDEquivProof struct {
	Slot    int    `msgpack:"sl"`
	Digest1 []byte `msgpack:"d1"`
	Sig1    []byte `msgpack:"s1"`
	Digest2 []byte `msgpack:"d2"`
	Sig2    []byte `msgpack:"s2"`
}

// APIDForwardSlot carries one slot's erasure-coded shard, Merkle proof, root, and sender signature in Optimized APID (Reti Fig. 6 & Fig. 8).
type APIDForwardSlot struct {
	Root     []byte   `msgpack:"r"`
	Branch   [][]byte `msgpack:"b,omitempty"`
	Fragment []byte   `msgpack:"f,omitempty"`
	Sig      []byte   `msgpack:"sg,omitempty"`
}

// APIDMessage encodes Vanilla APID (Reti Fig. 4), Optimized APID (Reti Fig. 6), and Reti REP (Reti Fig. 7 & 8) wire messages.
type APIDMessage struct {
	Mtype     TypeOfMessage     `msgpack:"t"`
	Instance  int               `msgpack:"i"`
	Epoch     int               `msgpack:"e,omitempty"`
	Source    int64             `msgpack:"s"`
	Dealer    int64             `msgpack:"d"`
	StartSlot int               `msgpack:"ss,omitempty"`
	EndSlot   int               `msgpack:"es,omitempty"`
	IsBot     bool              `msgpack:"bt,omitempty"`
	Digest    []byte            `msgpack:"h,omitempty"`
	Value     []byte            `msgpack:"v,omitempty"`
	Sig       []byte            `msgpack:"sg,omitempty"`
	Slots     []APIDForwardSlot `msgpack:"sl,omitempty"`
	Proof     *APIDEquivProof   `msgpack:"pf,omitempty"`
}

// Serialize encodes APIDMessage in a single flat binary allocation without reflection overhead.
func (m *APIDMessage) Serialize() ([]byte, error) {
	total := 4 + 4 + 8*6 + 1 + (4 + len(m.Digest)) + (4 + len(m.Value)) + (4 + len(m.Sig)) + 4 + 1
	for idx := range m.Slots {
		sl := &m.Slots[idx]
		total += (4 + len(sl.Root)) + branchWireSize(sl.Branch) + (4 + len(sl.Fragment)) + (4 + len(sl.Sig))
	}
	if m.Proof != nil {
		total += 8 + (4 + len(m.Proof.Digest1)) + (4 + len(m.Proof.Sig1)) + (4 + len(m.Proof.Digest2)) + (4 + len(m.Proof.Sig2))
	}
	buf := make([]byte, total)
	buf[0], buf[1], buf[2], buf[3] = 'R', 'A', 'P', 1
	off := 4
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(m.Mtype))
	off += 4
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Instance))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Epoch))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Source))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Dealer))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.StartSlot))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.EndSlot))
	off += 8
	if m.IsBot {
		buf[off] = 1
	}
	off++
	off = putBytes32(buf, off, m.Digest)
	off = putBytes32(buf, off, m.Value)
	off = putBytes32(buf, off, m.Sig)
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(m.Slots)))
	off += 4
	for idx := range m.Slots {
		sl := &m.Slots[idx]
		off = putBytes32(buf, off, sl.Root)
		off = putBranch(buf, off, sl.Branch)
		off = putBytes32(buf, off, sl.Fragment)
		off = putBytes32(buf, off, sl.Sig)
	}
	if m.Proof != nil {
		buf[off] = 1
		off++
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Proof.Slot))
		off += 8
		off = putBytes32(buf, off, m.Proof.Digest1)
		off = putBytes32(buf, off, m.Proof.Sig1)
		off = putBytes32(buf, off, m.Proof.Digest2)
		off = putBytes32(buf, off, m.Proof.Sig2)
	} else {
		buf[off] = 0
		off++
	}
	return buf, nil
}

func DeserializeAPIDMessage(b []byte) (APIDMessage, error) {
	if len(b) >= 4 && b[0] == 'R' && b[1] == 'A' && b[2] == 'P' && b[3] == 1 {
		if len(b) < 74 {
			return APIDMessage{}, fmt.Errorf("truncated binary APIDMessage")
		}
		var m APIDMessage
		off := 4
		m.Mtype = TypeOfMessage(int32(binary.BigEndian.Uint32(b[off : off+4])))
		off += 4
		m.Instance = int(int64(binary.BigEndian.Uint64(b[off : off+8])))
		off += 8
		m.Epoch = int(int64(binary.BigEndian.Uint64(b[off : off+8])))
		off += 8
		m.Source = int64(binary.BigEndian.Uint64(b[off : off+8]))
		off += 8
		m.Dealer = int64(binary.BigEndian.Uint64(b[off : off+8]))
		off += 8
		m.StartSlot = int(int64(binary.BigEndian.Uint64(b[off : off+8])))
		off += 8
		m.EndSlot = int(int64(binary.BigEndian.Uint64(b[off : off+8])))
		off += 8
		m.IsBot = b[off] != 0
		off++
		var ok bool
		if m.Digest, off, ok = getBytes32(b, off); !ok {
			return APIDMessage{}, fmt.Errorf("invalid APIDMessage Digest")
		}
		if m.Mtype == APID_OPT_SEND || m.Mtype == APID_LAZY_SEND || m.Mtype == APID_FAST_SEND {
			if m.Value, off, ok = getBytes32View(b, off); !ok {
				return APIDMessage{}, fmt.Errorf("invalid APIDMessage Value")
			}
		} else {
			if m.Value, off, ok = getBytes32(b, off); !ok {
				return APIDMessage{}, fmt.Errorf("invalid APIDMessage Value")
			}
		}
		if m.Sig, off, ok = getBytes32(b, off); !ok {
			return APIDMessage{}, fmt.Errorf("invalid APIDMessage Sig")
		}
		if off+4 > len(b) {
			return APIDMessage{}, fmt.Errorf("invalid APIDMessage Slots count")
		}
		slotCnt := int(binary.BigEndian.Uint32(b[off : off+4]))
		off += 4
		if slotCnt < 0 || slotCnt > MaxRetiBundleSlots {
			return APIDMessage{}, fmt.Errorf("out-of-bounds APIDMessage Slots count %d", slotCnt)
		}
		if slotCnt > 0 {
			m.Slots = make([]APIDForwardSlot, slotCnt)
			for i := 0; i < slotCnt; i++ {
				if m.Slots[i].Root, off, ok = getBytes32(b, off); !ok {
					return APIDMessage{}, fmt.Errorf("invalid APIDForwardSlot Root")
				}
				if m.Slots[i].Branch, off, ok = getBranch(b, off); !ok {
					return APIDMessage{}, fmt.Errorf("invalid APIDForwardSlot Branch")
				}
				if m.Slots[i].Fragment, off, ok = getBytes32(b, off); !ok {
					return APIDMessage{}, fmt.Errorf("invalid APIDForwardSlot Fragment")
				}
				if m.Slots[i].Sig, off, ok = getBytes32(b, off); !ok {
					return APIDMessage{}, fmt.Errorf("invalid APIDForwardSlot Sig")
				}
			}
		}
		if off >= len(b) {
			return APIDMessage{}, fmt.Errorf("missing APIDMessage Proof flag")
		}
		hasProof := b[off] != 0
		off++
		if hasProof {
			if off+8 > len(b) {
				return APIDMessage{}, fmt.Errorf("truncated APIDEquivProof")
			}
			pf := &APIDEquivProof{
				Slot: int(int64(binary.BigEndian.Uint64(b[off : off+8]))),
			}
			off += 8
			if pf.Digest1, off, ok = getBytes32(b, off); !ok {
				return APIDMessage{}, fmt.Errorf("invalid APIDEquivProof Digest1")
			}
			if pf.Sig1, off, ok = getBytes32(b, off); !ok {
				return APIDMessage{}, fmt.Errorf("invalid APIDEquivProof Sig1")
			}
			if pf.Digest2, off, ok = getBytes32(b, off); !ok {
				return APIDMessage{}, fmt.Errorf("invalid APIDEquivProof Digest2")
			}
			if pf.Sig2, off, ok = getBytes32(b, off); !ok {
				return APIDMessage{}, fmt.Errorf("invalid APIDEquivProof Sig2")
			}
			m.Proof = pf
		}
		return m, nil
	}
	var m APIDMessage
	err := msgpack.Unmarshal(b, &m)
	return m, err
}
