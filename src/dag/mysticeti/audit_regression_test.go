package mysticeti

import (
	"bytes"
	"fmt"
	"bftlib/src/message"
	"testing"
)

func TestMysticetiPrevPrimarySupportAndCrossWindowRetention(t *testing.T) {
	const n = 4
	_, suite, engines, commits, mu := setupTestEngines(n)
	eng := engines[0]

	// Part A: PrevPrimarySupported(2) requires >= 2f+1 (=3) round-2 blocks referencing round-1 primary (author 0).
	r1Hashes := make([][32]byte, n)
	for i := 0; i < n; i++ {
		wb, h := signTestWireBlock(suite[i], int64(i), 1, nil, []byte(fmt.Sprintf("r1-%d", i)))
		if err := eng.ingestVerifiedWireBlock(wb, h, int64(i)); err != nil {
			t.Fatalf("ingest r1[%d] failed: %v", i, err)
		}
		r1Hashes[i] = h
	}

	// Author 1 references {1, 2, 3} (omits primary 0); Author 2 references {2, 1, 3} (omits primary 0);
	// Author 3 references {3, 0, 1} (only 1 supporter of primary 0).
	wb1, h1 := signTestWireBlock(suite[1], 1, 2, [][32]byte{r1Hashes[1], r1Hashes[2], r1Hashes[3]}, nil)
	wb2, h2 := signTestWireBlock(suite[2], 2, 2, [][32]byte{r1Hashes[2], r1Hashes[1], r1Hashes[3]}, nil)
	wb3, h3 := signTestWireBlock(suite[3], 3, 2, [][32]byte{r1Hashes[3], r1Hashes[0], r1Hashes[1]}, nil)
	for _, item := range []struct {
		wb message.MysticetiWireBlock
		h  [32]byte
		id int64
	}{{wb1, h1, 1}, {wb2, h2, 2}, {wb3, h3, 3}} {
		if err := eng.ingestVerifiedWireBlock(item.wb, item.h, item.id); err != nil {
			t.Fatalf("ingest r2[%d] failed: %v", item.id, err)
		}
	}
	if eng.PrevPrimarySupported(2) {
		t.Fatalf("PrevPrimarySupported(2) must be false when only 1 of 3 round-2 blocks supports r1 primary")
	}

	// Add Author 0's round-2 block supporting r1[0] (2 supporters: still < 3).
	wb0, h0r2 := signTestWireBlock(suite[0], 0, 2, [][32]byte{r1Hashes[0], r1Hashes[1], r1Hashes[2]}, nil)
	if err := eng.ingestVerifiedWireBlock(wb0, h0r2, 0); err != nil {
		t.Fatalf("ingest r2[0] failed: %v", err)
	}
	if eng.PrevPrimarySupported(2) {
		t.Fatalf("PrevPrimarySupported(2) must still be false with only 2 supporting voters")
	}

	// Verify 3 supporting round-2 voters flips PrevPrimarySupported(2) to true.
	_, suiteA2, enginesA2, _, _ := setupTestEngines(n)
	engA2 := enginesA2[0]
	r1A2 := make([][32]byte, n)
	for i := 0; i < n; i++ {
		wb, h := signTestWireBlock(suiteA2[i], int64(i), 1, nil, nil)
		if err := engA2.ingestVerifiedWireBlock(wb, h, int64(i)); err != nil {
			t.Fatal(err)
		}
		r1A2[i] = h
	}
	for i := 0; i < 3; i++ {
		wb, h := signTestWireBlock(suiteA2[i], int64(i), 2, [][32]byte{r1A2[i], r1A2[0], r1A2[(i+1)%n], r1A2[(i+2)%n]}[:3], nil)
		if i == 0 {
			wb, h = signTestWireBlock(suiteA2[0], 0, 2, [][32]byte{r1A2[0], r1A2[1], r1A2[2]}, nil)
		}
		if err := engA2.ingestVerifiedWireBlock(wb, h, int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	if !engA2.PrevPrimarySupported(2) {
		t.Fatalf("PrevPrimarySupported(2) must be true once 2f+1 (=3) round-2 blocks support r1 primary")
	}

	// Part B: Cross-window (>256 rounds) retention of uncommitted blocks + lightweight committed stubs.
	_, suiteB, enginesB, commitsB, muB := setupTestEngines(n)
	target := enginesB[1]

	lateR1, h0 := signTestWireBlock(suiteB[0], 0, 1, nil, []byte("unreferenced-r1-payload"))
	if err := target.ingestVerifiedWireBlock(lateR1, h0, 0); err != nil {
		t.Fatalf("ingest lateR1 failed: %v", err)
	}

	prev := make([][32]byte, n)
	prev[0] = h0
	for i := 1; i <= 3; i++ {
		wb, h := signTestWireBlock(suiteB[i], int64(i), 1, nil, []byte(fmt.Sprintf("live-r1-%d", i)))
		if err := target.ingestVerifiedWireBlock(wb, h, int64(i)); err != nil {
			t.Fatalf("ingest live r1[%d] failed: %v", i, err)
		}
		prev[i] = h
	}

	const totalRounds = keepCommittedHeaderRounds + 8 // 264 > 256
	lateChain := make([]struct {
		wb message.MysticetiWireBlock
		h  [32]byte
	}, 0, totalRounds-1)

	for r := 2; r <= totalRounds; r++ {
		next := make([][32]byte, n)
		// Author 0 builds its valid chain referencing {0, 1, 2}, withheld from target until after pruning.
		wbA0, hA0 := signTestWireBlock(suiteB[0], 0, r, [][32]byte{prev[0], prev[1], prev[2]}, nil)
		lateChain = append(lateChain, struct {
			wb message.MysticetiWireBlock
			h  [32]byte
		}{wb: wbA0, h: hA0})
		next[0] = hA0

		for i := 1; i <= 3; i++ {
			parents := [][32]byte{prev[i], prev[1+(i%3)], prev[1+((i+1)%3)]}
			wb, h := signTestWireBlock(suiteB[i], int64(i), r, parents, nil)
			if err := target.ingestVerifiedWireBlock(wb, h, int64(i)); err != nil {
				t.Fatalf("round %d author %d ingest failed: %v", r, i, err)
			}
			next[i] = h
		}
		prev = next
	}

	target.mu.Lock()
	minHdr := target.minHeaderRound
	b0 := target.blocksByHash[h0]
	uncommittedBefore := target.uncommittedPayloadBlocks
	target.mu.Unlock()

	if minHdr <= 1 {
		t.Fatalf("expected minHeaderRound > 1 after %d rounds, got %d", totalRounds, minHdr)
	}
	if b0 == nil || b0.Delivered || !bytes.Equal(b0.Payload, []byte("unreferenced-r1-payload")) {
		t.Fatalf("undelivered round-1 block lost or stripped across pruning window: %+v", b0)
	}
	if uncommittedBefore != 1 {
		t.Fatalf("uncommittedPayloadBlocks=%d before late chain catch-up, want 1", uncommittedBefore)
	}

	// Deliver Author 0's withheld 263-round chain; stubs in blocksByHash must prevent any orphan gap.
	for _, item := range lateChain {
		if err := target.ingestVerifiedWireBlock(item.wb, item.h, 0); err != nil {
			t.Fatalf("lateChain round %d ingest failed: %v", item.wb.Round, err)
		}
	}
	target.mu.Lock()
	orphanCnt := len(target.orphans)
	target.mu.Unlock()
	if orphanCnt != 0 {
		t.Fatalf("expected 0 orphans after ingesting late chain across >256-round window, got %d", orphanCnt)
	}

	// Advance 3 more rounds where all validators reference Author 0's tip so round 265's anchor commits lateR1!
	for r := totalRounds + 1; r <= totalRounds+3; r++ {
		next := make([][32]byte, n)
		for i := 0; i < n; i++ {
			parents := [][32]byte{prev[i], prev[(i+1)%n], prev[(i+2)%n], prev[(i+3)%n]}
			wb, h := signTestWireBlock(suiteB[i], int64(i), r, parents, nil)
			if err := target.ingestVerifiedWireBlock(wb, h, int64(i)); err != nil {
				t.Fatalf("post-catchup round %d author %d ingest failed: %v", r, i, err)
			}
			next[i] = h
		}
		prev = next
	}

	target.mu.Lock()
	uncommittedAfter := target.uncommittedPayloadBlocks
	b0Delivered := target.blocksByHash[h0] != nil && target.blocksByHash[h0].Delivered
	target.mu.Unlock()
	if !b0Delivered || uncommittedAfter != 0 {
		t.Fatalf("expected lateR1 delivered and uncommittedPayloadBlocks=0, got delivered=%v count=%d", b0Delivered, uncommittedAfter)
	}

	muB.Lock()
	foundLatePayload := false
	for _, c := range commitsB[1] {
		for _, blk := range c.OrderedBlocks {
			if blk != nil && bytes.Equal(blk.Payload, []byte("unreferenced-r1-payload")) {
				foundLatePayload = true
			}
		}
	}
	muB.Unlock()
	_ = commits
	_ = mu
	if !foundLatePayload {
		t.Fatalf("committed payloads did not include unreferenced round-1 payload after catch-up")
	}
}
