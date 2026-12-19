package cryptolib

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

func GenHash(input []byte) []byte {
	if len(input) == 0 {
		return nil
	}
	sum := sha256.Sum256(input)
	return sum[:]
}

func GenInstanceHash(instanceid []byte, input []byte) []byte {
	if len(input) == 0 && len(instanceid) == 0 {
		return nil
	}
	h := sha256.New()
	h.Write(instanceid)
	h.Write(input)
	return h.Sum(nil)
}

// GenCoinInput builds a collision-free, domain-separated PRF input for common coins.
// roundnum < 0 is reserved for MVBA leader election (instanceid = epoch);
// roundnum >= 0 is used for RABA rounds (instanceid = abaInstance, roundnum = round).
func GenCoinInput(instanceid int, roundnum int) []byte {
	prefix := "FIN-COIN-RABA:"
	if roundnum < 0 {
		prefix = "FIN-COIN-ELECTION:"
	}
	buf := make([]byte, len(prefix)+16)
	copy(buf, prefix)
	binary.BigEndian.PutUint64(buf[len(prefix):len(prefix)+8], uint64(instanceid))
	binary.BigEndian.PutUint64(buf[len(prefix)+8:len(prefix)+16], uint64(roundnum))
	return buf
}

func merkleLeafHash(idx int, total int, shard []byte) []byte {
	var hdr [9]byte
	hdr[0] = 0x00
	binary.BigEndian.PutUint32(hdr[1:5], uint32(idx))
	binary.BigEndian.PutUint32(hdr[5:9], uint32(total))
	h := sha256.New()
	h.Write(hdr[:])
	h.Write(shard)
	return h.Sum(nil)
}

func merkleInnerHash(left []byte, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// BuildMerkleTree builds an index-bound, domain-separated Merkle tree over shards
// and returns the 32-byte root along with the sibling proof path for each leaf index.
func BuildMerkleTree(shards [][]byte) ([]byte, [][][]byte) {
	total := len(shards)
	if total == 0 {
		return nil, nil
	}
	proofs := make([][][]byte, total)
	level := make([][]byte, total)
	positions := make([]int, total)
	for i := 0; i < total; i++ {
		level[i] = merkleLeafHash(i, total, shards[i])
		positions[i] = i
	}
	for len(level) > 1 {
		m := len(level)
		for leafIdx := 0; leafIdx < total; leafIdx++ {
			pos := positions[leafIdx]
			sib := pos ^ 1
			if sib < m {
				cp := make([]byte, len(level[sib]))
				copy(cp, level[sib])
				proofs[leafIdx] = append(proofs[leafIdx], cp)
			}
			positions[leafIdx] = pos / 2
		}
		next := make([][]byte, (m+1)/2)
		for j := 0; j < m; j += 2 {
			if j+1 < m {
				next[j/2] = merkleInnerHash(level[j], level[j+1])
			} else {
				next[j/2] = level[j]
			}
		}
		level = next
	}
	root := make([]byte, len(level[0]))
	copy(root, level[0])
	return root, proofs
}

// VerifyMerkleProof verifies that shard at index idx (out of total leaves)
// hashes up to root via proof.
func VerifyMerkleProof(root []byte, idx int, total int, shard []byte, proof [][]byte) bool {
	if total <= 0 || idx < 0 || idx >= total || len(root) != sha256.Size {
		return false
	}
	cur := merkleLeafHash(idx, total, shard)
	pos := idx
	m := total
	pIdx := 0
	for m > 1 {
		if (pos ^ 1) < m {
			if pIdx >= len(proof) || len(proof[pIdx]) != sha256.Size {
				return false
			}
			sib := proof[pIdx]
			pIdx++
			if pos%2 == 0 {
				cur = merkleInnerHash(cur, sib)
			} else {
				cur = merkleInnerHash(sib, cur)
			}
		}
		pos /= 2
		m = (m + 1) / 2
	}
	return pIdx == len(proof) && bytes.Equal(cur, root)
}
