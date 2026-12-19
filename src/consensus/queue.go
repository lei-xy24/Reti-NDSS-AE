package consensus

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	mathrand "math/rand"
	"bftlib/src/utils"
	"sort"
	"sync"
)

// RequestQueue buffers inbound client requests, supporting both destructive FIFO popping
// (for per-sender multi-chain streams where every certified slot is ordered contiguously)
// and non-destructive window sampling + post-commit removal (`buf := buf - block_r`)
// for serial ACS-based Atomic Broadcast protocols (FIN, Dumbo, sDumbo).
type RequestQueue struct {
	mu       sync.Mutex
	items    [][]byte
	itemIDs  []uint64
	nextID   uint64
	maxBatch int
	rng      *mathrand.Rand
	notifyCh chan struct{}
}

func newCryptoSeededRand() *mathrand.Rand {
	var seedBytes [8]byte
	if _, err := rand.Read(seedBytes[:]); err == nil {
		return mathrand.New(mathrand.NewSource(int64(binary.BigEndian.Uint64(seedBytes[:]))))
	}
	return mathrand.New(mathrand.NewSource(0x54504b4552414e44))
}

func NewRequestQueue(maxBatch int) *RequestQueue {
	if maxBatch <= 0 {
		maxBatch = 1
	}
	return &RequestQueue{
		maxBatch: maxBatch,
		rng:      newCryptoSeededRand(),
		notifyCh: make(chan struct{}, 1),
	}
}

func (q *RequestQueue) signal() {
	select {
	case q.notifyCh <- struct{}{}:
	default:
	}
}

func (q *RequestQueue) Append(item []byte) {
	if len(item) == 0 {
		return
	}
	cp := utils.CopyBytes(item)
	q.mu.Lock()
	q.nextID++
	q.items = append(q.items, cp)
	q.itemIDs = append(q.itemIDs, q.nextID)
	q.mu.Unlock()
	q.signal()
}

func (q *RequestQueue) AppendBatch(batch [][]byte) {
	if len(batch) == 0 {
		return
	}
	copied := make([][]byte, 0, len(batch))
	for _, item := range batch {
		if len(item) > 0 {
			copied = append(copied, utils.CopyBytes(item))
		}
	}
	if len(copied) == 0 {
		return
	}
	q.mu.Lock()
	for _, cp := range copied {
		q.nextID++
		q.items = append(q.items, cp)
		q.itemIDs = append(q.itemIDs, q.nextID)
	}
	q.mu.Unlock()
	q.signal()
}

// AppendBatchOwned appends pre-allocated immutable request slices without per-item deep-copy overhead.
func (q *RequestQueue) AppendBatchOwned(batch [][]byte) {
	if len(batch) == 0 {
		return
	}
	q.mu.Lock()
	for _, item := range batch {
		if len(item) == 0 {
			continue
		}
		q.nextID++
		q.items = append(q.items, item)
		q.itemIDs = append(q.itemIDs, q.nextID)
	}
	q.mu.Unlock()
	q.signal()
}

func (q *RequestQueue) Len() int {
	q.mu.Lock()
	n := len(q.items)
	q.mu.Unlock()
	return n
}

// NotifyChan returns the wake-up notification channel signaled when new requests arrive.
func (q *RequestQueue) NotifyChan() <-chan struct{} {
	return q.notifyCh
}

func (q *RequestQueue) popLocked(take int) ([][]byte, int, bool) {
	batch := make([][]byte, take)
	copy(batch, q.items[:take])

	rem := len(q.items) - take
	copy(q.items, q.items[take:])
	copy(q.itemIDs, q.itemIDs[take:])
	for i := rem; i < len(q.items); i++ {
		q.items[i] = nil
		q.itemIDs[i] = 0
	}
	q.items = q.items[:rem]
	q.itemIDs = q.itemIDs[:rem]
	return batch, len(batch[0]), rem > 0
}

// TryPopBatch pops up to maxBatch queued client requests without blocking.
func (q *RequestQueue) TryPopBatch() ([][]byte, int, bool) {
	q.mu.Lock()
	if len(q.items) == 0 {
		q.mu.Unlock()
		return nil, 0, false
	}
	take := len(q.items)
	if take > q.maxBatch {
		take = q.maxBatch
	}
	batch, reqSize, hasMore := q.popLocked(take)
	q.mu.Unlock()

	if hasMore {
		q.signal()
	}
	return batch, reqSize, true
}

// WaitAndPopBatch blocks until at least one client request is queued (or ctx is cancelled)
// and pops up to maxBatch requests along with the byte length of the first request.
func (q *RequestQueue) WaitAndPopBatch(ctx context.Context) ([][]byte, int, bool) {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			take := len(q.items)
			if take > q.maxBatch {
				take = q.maxBatch
			}
			batch, reqSize, hasMore := q.popLocked(take)
			q.mu.Unlock()

			if hasMore {
				q.signal()
			}
			return batch, reqSize, true
		}
		q.mu.Unlock()

		select {
		case <-q.notifyCh:
		case <-ctx.Done():
			return nil, 0, false
		}
	}
}

// PeekFrontBatch non-destructively selects up to maxBatch transactions from the front of the buffer
// (used by signature-free FIN so unselected honest proposals remain buffered until committed).
func (q *RequestQueue) PeekFrontBatch() ([][]byte, []uint64, int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return nil, nil, 0, false
	}
	take := len(q.items)
	if take > q.maxBatch {
		take = q.maxBatch
	}
	batch := make([][]byte, take)
	copy(batch, q.items[:take])
	ids := make([]uint64, take)
	copy(ids, q.itemIDs[:take])
	return batch, ids, len(batch[0]), true
}

// SampleWindowBatch non-destructively samples up to maxBatch (= floor(B/n)) distinct transactions
// uniformly at random from the front B = windowMult * maxBatch elements of buf
// (Dumbo CCS '20 §8.1 step 1 & Speeding Dumbo NDSS '22 Appendix A step 1).
func (q *RequestQueue) SampleWindowBatch(windowMult int) ([][]byte, []uint64, int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return nil, nil, 0, false
	}
	win := len(q.items)
	if windowMult > 1 {
		capWin := windowMult * q.maxBatch
		if capWin > q.maxBatch && win > capWin {
			win = capWin
		}
	}
	if win <= q.maxBatch {
		batch := make([][]byte, win)
		copy(batch, q.items[:win])
		ids := make([]uint64, win)
		copy(ids, q.itemIDs[:win])
		return batch, ids, len(batch[0]), true
	}

	// Partial Fisher-Yates shuffle over [0..win-1] to draw maxBatch distinct indices without replacement.
	perm := make([]int, win)
	for i := 0; i < win; i++ {
		perm[i] = i
	}
	take := q.maxBatch
	for i := 0; i < take; i++ {
		j := i + q.rng.Intn(win-i)
		perm[i], perm[j] = perm[j], perm[i]
	}
	chosen := perm[:take]
	sort.Ints(chosen)

	batch := make([][]byte, take)
	ids := make([]uint64, take)
	for k, idx := range chosen {
		batch[k] = q.items[idx]
		ids[k] = q.itemIDs[idx]
	}
	return batch, ids, len(batch[0]), true
}

// RemoveCommitted deletes only this replica's own proposed queue entries (identified by ownPickedIDs)
// when this replica's proposal was included in the decided ACS subset (ownSelected == true).
// Unselected proposals (ownSelected == false) remain queued for subsequent epochs, and independent
// transactions with identical byte payloads are never prematurely deleted across replicas.
func (q *RequestQueue) RemoveCommitted(ownSelected bool, ownPickedIDs []uint64) {
	if !ownSelected || len(ownPickedIDs) == 0 {
		return
	}
	q.mu.Lock()
	total := len(q.items)
	if total == 0 {
		q.mu.Unlock()
		return
	}

	removed := make([]bool, total)
	removedCnt := 0

	if len(ownPickedIDs) <= 8 {
		for i, id := range q.itemIDs {
			for _, pid := range ownPickedIDs {
				if id == pid {
					removed[i] = true
					removedCnt++
					break
				}
			}
		}
	} else {
		idSet := make(map[uint64]struct{}, len(ownPickedIDs))
		for _, pid := range ownPickedIDs {
			idSet[pid] = struct{}{}
		}
		for i, id := range q.itemIDs {
			if _, hit := idSet[id]; hit {
				removed[i] = true
				removedCnt++
			}
		}
	}

	if removedCnt == 0 {
		q.mu.Unlock()
		return
	}

	writePos := 0
	for i := 0; i < total; i++ {
		if !removed[i] {
			q.items[writePos] = q.items[i]
			q.itemIDs[writePos] = q.itemIDs[i]
			writePos++
		}
	}
	for i := writePos; i < total; i++ {
		q.items[i] = nil
		q.itemIDs[i] = 0
	}
	q.items = q.items[:writePos]
	q.itemIDs = q.itemIDs[:writePos]
	hasMore := writePos > 0
	q.mu.Unlock()

	if hasMore {
		q.signal()
	}
}
