package message

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const mysticetiBlockHashDomain = "MYSTICETI-DAG-BLOCK-V1:"

// MysticetiWireBlock carries an uncertified Mysticeti DAG block B = (Author, Round, Parents, Payload, Sig).
type MysticetiWireBlock struct {
	Author  int64
	Round   int
	Parents [][32]byte
	Payload []byte
	Sig     []byte
}

// ComputeHash computes the canonical domain-separated SHA-256 digest of B = (Author, Round, Parents, SHA256(Payload)).
func (b *MysticetiWireBlock) ComputeHash() [32]byte {
	payloadHash := sha256.Sum256(b.Payload)
	h := sha256.New()
	h.Write([]byte(mysticetiBlockHashDomain))
	var hdr [20]byte
	binary.BigEndian.PutUint64(hdr[0:8], uint64(b.Author))
	binary.BigEndian.PutUint64(hdr[8:16], uint64(b.Round))
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(b.Parents)))
	h.Write(hdr[:])
	for i := range b.Parents {
		h.Write(b.Parents[i][:])
	}
	h.Write(payloadHash[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func mysticetiWireBlockSize(b *MysticetiWireBlock) int {
	return 8 + 8 + 4 + 32*len(b.Parents) + (4 + len(b.Payload)) + (4 + len(b.Sig))
}

func putMysticetiWireBlock(dst []byte, off int, b *MysticetiWireBlock) int {
	binary.BigEndian.PutUint64(dst[off:off+8], uint64(b.Author))
	off += 8
	binary.BigEndian.PutUint64(dst[off:off+8], uint64(b.Round))
	off += 8
	binary.BigEndian.PutUint32(dst[off:off+4], uint32(len(b.Parents)))
	off += 4
	for i := range b.Parents {
		copy(dst[off:off+32], b.Parents[i][:])
		off += 32
	}
	off = putBytes32(dst, off, b.Payload)
	off = putBytes32(dst, off, b.Sig)
	return off
}

func getMysticetiWireBlock(src []byte, off int) (MysticetiWireBlock, int, bool) {
	if off+20 > len(src) {
		return MysticetiWireBlock{}, off, false
	}
	var blk MysticetiWireBlock
	blk.Author = int64(binary.BigEndian.Uint64(src[off : off+8]))
	off += 8
	blk.Round = int(int64(binary.BigEndian.Uint64(src[off : off+8])))
	off += 8
	parentCnt := int(binary.BigEndian.Uint32(src[off : off+4]))
	off += 4
	if parentCnt < 0 || parentCnt > 8192 || off+parentCnt*32 > len(src) {
		return MysticetiWireBlock{}, off, false
	}
	if parentCnt > 0 {
		blk.Parents = make([][32]byte, parentCnt)
		for i := 0; i < parentCnt; i++ {
			copy(blk.Parents[i][:], src[off:off+32])
			off += 32
		}
	}
	var ok bool
	if blk.Payload, off, ok = getBytes32(src, off); !ok {
		return MysticetiWireBlock{}, off, false
	}
	if blk.Sig, off, ok = getBytes32(src, off); !ok {
		return MysticetiWireBlock{}, off, false
	}
	return blk, off, true
}

// MysticetiMessage encodes MYSTICETI_BLOCK, MYSTICETI_SYNC_REQ, and MYSTICETI_SYNC_RESP wire frames.
type MysticetiMessage struct {
	Mtype         TypeOfMessage
	Source        int64
	Block         MysticetiWireBlock
	MissingHashes [][32]byte
	Blocks        []MysticetiWireBlock
}

// Serialize encodes MysticetiMessage in a single flat binary buffer without reflection overhead.
func (m *MysticetiMessage) Serialize() ([]byte, error) {
	total := 4 + 4 + 8
	switch m.Mtype {
	case MYSTICETI_BLOCK:
		total += mysticetiWireBlockSize(&m.Block)
	case MYSTICETI_SYNC_REQ:
		total += 4 + 32*len(m.MissingHashes)
	case MYSTICETI_SYNC_RESP:
		total += 4
		for i := range m.Blocks {
			total += mysticetiWireBlockSize(&m.Blocks[i])
		}
	default:
		return nil, fmt.Errorf("unknown MysticetiMessage type %d", m.Mtype)
	}

	buf := make([]byte, total)
	buf[0], buf[1], buf[2], buf[3] = 'M', 'Y', 'S', 1
	off := 4
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(m.Mtype))
	off += 4
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(m.Source))
	off += 8

	switch m.Mtype {
	case MYSTICETI_BLOCK:
		off = putMysticetiWireBlock(buf, off, &m.Block)
	case MYSTICETI_SYNC_REQ:
		binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(m.MissingHashes)))
		off += 4
		for i := range m.MissingHashes {
			copy(buf[off:off+32], m.MissingHashes[i][:])
			off += 32
		}
	case MYSTICETI_SYNC_RESP:
		binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(m.Blocks)))
		off += 4
		for i := range m.Blocks {
			off = putMysticetiWireBlock(buf, off, &m.Blocks[i])
		}
	}
	return buf, nil
}

// DeserializeMysticetiMessage decodes a binary MysticetiMessage frame.
func DeserializeMysticetiMessage(b []byte) (MysticetiMessage, error) {
	if len(b) < 16 || b[0] != 'M' || b[1] != 'Y' || b[2] != 'S' || b[3] != 1 {
		return MysticetiMessage{}, fmt.Errorf("invalid MysticetiMessage header")
	}
	var m MysticetiMessage
	off := 4
	m.Mtype = TypeOfMessage(int32(binary.BigEndian.Uint32(b[off : off+4])))
	off += 4
	m.Source = int64(binary.BigEndian.Uint64(b[off : off+8]))
	off += 8

	switch m.Mtype {
	case MYSTICETI_BLOCK:
		var ok bool
		m.Block, off, ok = getMysticetiWireBlock(b, off)
		if !ok || off != len(b) {
			return MysticetiMessage{}, fmt.Errorf("invalid MYSTICETI_BLOCK payload")
		}
	case MYSTICETI_SYNC_REQ:
		if off+4 > len(b) {
			return MysticetiMessage{}, fmt.Errorf("truncated MYSTICETI_SYNC_REQ")
		}
		cnt := int(binary.BigEndian.Uint32(b[off : off+4]))
		off += 4
		if cnt < 0 || cnt > 4096 || off+cnt*32 != len(b) {
			return MysticetiMessage{}, fmt.Errorf("invalid MYSTICETI_SYNC_REQ count %d", cnt)
		}
		if cnt > 0 {
			m.MissingHashes = make([][32]byte, cnt)
			for i := 0; i < cnt; i++ {
				copy(m.MissingHashes[i][:], b[off:off+32])
				off += 32
			}
		}
	case MYSTICETI_SYNC_RESP:
		if off+4 > len(b) {
			return MysticetiMessage{}, fmt.Errorf("truncated MYSTICETI_SYNC_RESP")
		}
		cnt := int(binary.BigEndian.Uint32(b[off : off+4]))
		off += 4
		if cnt < 0 || cnt > 1024 {
			return MysticetiMessage{}, fmt.Errorf("invalid MYSTICETI_SYNC_RESP count %d", cnt)
		}
		if cnt > 0 {
			m.Blocks = make([]MysticetiWireBlock, cnt)
			for i := 0; i < cnt; i++ {
				var ok bool
				m.Blocks[i], off, ok = getMysticetiWireBlock(b, off)
				if !ok {
					return MysticetiMessage{}, fmt.Errorf("invalid block #%d in MYSTICETI_SYNC_RESP", i)
				}
			}
		}
		if off != len(b) {
			return MysticetiMessage{}, fmt.Errorf("trailing bytes in MYSTICETI_SYNC_RESP")
		}
	default:
		return MysticetiMessage{}, fmt.Errorf("unsupported MysticetiMessage type %d", m.Mtype)
	}
	return m, nil
}
