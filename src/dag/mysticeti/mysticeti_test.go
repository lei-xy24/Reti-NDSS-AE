package mysticeti

import (
	"bytes"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"reflect"
	"sync"
	"testing"
	"time"
)

type testNodeHandler struct {
	eng *Engine
}

func (h *testNodeHandler) HandleClientRequest(_ bool, _ []byte) {}
func (h *testNodeHandler) HandleRBCMsg(_ []byte)                {}
func (h *testNodeHandler) HandleABAMsg(_ []byte)                {}
func (h *testNodeHandler) HandlePRFMsg(_ []byte)                {}
func (h *testNodeHandler) HandleECRBCMsg(raw []byte)            { h.eng.HandleDataMsg(raw) }
func (h *testNodeHandler) HandleMVBAMsg(raw []byte)             { h.eng.HandleCtrlMsg(raw) }

func setupTestEngines(n int) (*communication.InMemoryNetwork, []*cryptolib.Crypto, []*Engine, [][]*RoundCommit, *sync.Mutex) {
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	engines := make([]*Engine, n)
	commits := make([][]*RoundCommit, n)
	var mu sync.Mutex

	for i := 0; i < n; i++ {
		idx := i
		tr := net.TransportFor(int64(i), suite[i])
		eng := NewEngine(int64(i), n, message.ECRBC, message.MVBA, suite[i], tr, logging.NewDiscardLogger())
		eng.SetCommitHandler(func(c RoundCommit) {
			cp := c
			mu.Lock()
			commits[idx] = append(commits[idx], &cp)
			mu.Unlock()
		})
		engines[i] = eng
		net.Register(int64(i), suite[i], &testNodeHandler{eng: eng})
	}
	return net, suite, engines, commits, &mu
}

func signTestWireBlock(crypto *cryptolib.Crypto, author int64, round int, parents [][32]byte, payload []byte) (message.MysticetiWireBlock, [32]byte) {
	wb := message.MysticetiWireBlock{
		Author:  author,
		Round:   round,
		Parents: parents,
		Payload: payload,
	}
	h := wb.ComputeHash()
	wb.Sig = crypto.ECDSA().Sign(FormatBlockSigPayload(author, round, h))
	return wb, h
}

func TestMysticetiWireSerializationAndStructuralValidation(t *testing.T) {
	const n = 4
	_, suite, engines, _, _ := setupTestEngines(n)

	// Valid round-1 genesis blocks from all 4 validators.
	r1Hashes := make([][32]byte, n)
	for i := 0; i < n; i++ {
		wb, h := signTestWireBlock(suite[i], int64(i), 1, nil, []byte(fmt.Sprintf("r1-v%d", i)))
		msg := message.MysticetiMessage{
			Mtype:  message.MYSTICETI_BLOCK,
			Source: int64(i),
			Block:  wb,
		}
		raw, err := msg.Serialize()
		if err != nil {
			t.Fatalf("Serialize failed: %v", err)
		}
		dec, err := message.DeserializeMysticetiMessage(raw)
		if err != nil {
			t.Fatalf("Deserialize failed: %v", err)
		}
		if dec.Block.ComputeHash() != h {
			t.Fatalf("round-trip hash mismatch")
		}
		if err := engines[0].ingestVerifiedWireBlock(wb, h, int64(i)); err != nil {
			t.Fatalf("valid round-1 block rejected: %v", err)
		}
		r1Hashes[i] = h
	}

	// Reject round-2 block whose first parent is NOT authored by the block's author (§II-C).
	badFirstParent, badH1 := signTestWireBlock(suite[1], 1, 2, [][32]byte{r1Hashes[0], r1Hashes[1], r1Hashes[2]}, []byte("bad-first"))
	if err := engines[0].ingestVerifiedWireBlock(badFirstParent, badH1, 1); err == nil {
		t.Fatalf("expected rejection when Parents[0].Author != block.Author")
	}

	// Reject round-2 block with fewer than 2f+1 (=3) parents from round 1.
	shortQuorum, badH2 := signTestWireBlock(suite[1], 1, 2, [][32]byte{r1Hashes[1], r1Hashes[2]}, []byte("short"))
	if _, ok := engines[0].verifyWireBlockBasic(&shortQuorum); ok {
		t.Fatalf("expected verifyWireBlockBasic to reject < 2f+1 parents")
	}
	_ = badH2

	// Reject forged ECDSA signature.
	forged, _ := signTestWireBlock(suite[2], 1, 1, nil, []byte("forged-author"))
	if _, ok := engines[0].verifyWireBlockBasic(&forged); ok {
		t.Fatalf("expected verifyWireBlockBasic to reject forged ECDSA signature")
	}
}

func TestMysticetiDirectCommitThreeRounds(t *testing.T) {
	const n = 4
	_, _, engines, commits, mu := setupTestEngines(n)

	// Propose rounds 1, 2, 3 across all 4 honest validators.
	for r := 1; r <= 3; r++ {
		for i := 0; i < n; i++ {
			if r > 1 {
				deadline := time.Now().Add(2 * time.Second)
				for {
					_, _, _, ownOK, qOK, _, allOK, _ := engines[i].RoundStatus(r - 1)
					if ownOK && qOK && allOK {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("node %d timed out waiting for round %d quorum", i, r-1)
					}
					time.Sleep(2 * time.Millisecond)
				}
			}
			payload := []byte(fmt.Sprintf("tx-r%d-n%d", r, i))
			if _, err := engines[i].ProposeBlock(r, payload); err != nil {
				t.Fatalf("node %d ProposeBlock(r=%d) failed: %v", i, r, err)
			}
		}
	}

	// Round 3 completes wave 1 (DecisionRound(1) = 3): every replica must directly commit round 1!
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		allCommitted := true
		for i := 0; i < n; i++ {
			if len(commits[i]) < 1 {
				allCommitted = false
				break
			}
		}
		mu.Unlock()
		if allCommitted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 3-round direct commit")
		}
		time.Sleep(2 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	ref := commits[0][0]
	if ref.Round != 1 || len(ref.ProposerAnchors) != 2 || ref.ProposerAnchors[0] == nil || ref.ProposerAnchors[1] == nil {
		t.Fatalf("expected round 1 to commit both proposers (0 and 1), got %+v", ref)
	}
	for i := 1; i < n; i++ {
		got := commits[i][0]
		if len(got.OrderedBlocks) != len(ref.OrderedBlocks) {
			t.Fatalf("node %d OrderedBlocks len %d != node 0 len %d", i, len(got.OrderedBlocks), len(ref.OrderedBlocks))
		}
		for k := range ref.OrderedBlocks {
			if got.OrderedBlocks[k].Hash != ref.OrderedBlocks[k].Hash {
				t.Fatalf("node %d ordered block #%d hash mismatch", i, k)
			}
		}
	}
}

func TestMysticetiIndirectDecideCertifiedLinkAndSkip(t *testing.T) {
	// Test both branches of Algorithm 3 TryIndirectDecide:
	//  Branch A (CertifiedLink == true  -> indirect Commit)
	//  Branch B (CertifiedLink == false -> indirect Skip)
	for _, linkCertToAnchor := range []bool{true, false} {
		name := "IndirectCommit"
		if !linkCertToAnchor {
			name = "IndirectSkip"
		}
		t.Run(name, func(t *testing.T) {
			const n = 4 // f = 1, quorum = 3
			q := quorum.NewParams(n)
			suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
			eng := NewEngine(0, n, message.ECRBC, message.MVBA, suite[0], nil, logging.NewDiscardLogger())
			var decided []RoundCommit
			eng.SetCommitHandler(func(c RoundCommit) {
				decided = append(decided, c)
			})

			mustIngest := func(author int, round int, parents [][32]byte, tag string) [32]byte {
				wb, h := signTestWireBlock(suite[author], int64(author), round, parents, []byte(tag))
				if err := eng.ingestVerifiedWireBlock(wb, h, int64(author)); err != nil {
					t.Fatalf("ingest (%d, r=%d) failed: %v", author, round, err)
				}
				return h
			}

			// Round 1: all 4 validators propose. Primary proposer for r=1 is node 0 (l=0), secondary is node 1 (l=1).
			var r1 [4][32]byte
			for i := 0; i < n; i++ {
				r1[i] = mustIngest(i, 1, nil, fmt.Sprintf("r1-%d", i))
			}

			// Round 2 (voting round for r=1):
			// - Nodes 0, 1, 2 include r1[0] (3 votes for r1[0] -> enough for a certificate, AND only 1 node [node 3] omits r1[0] -> NOT skipped!).
			// - Nodes 1, 2, 3 include r1[1] (3 votes for r1[1]).
			var r2 [4][32]byte
			r2[0] = mustIngest(0, 2, [][32]byte{r1[0], r1[2], r1[3]}, "r2-0")
			r2[1] = mustIngest(1, 2, [][32]byte{r1[1], r1[0], r1[2]}, "r2-1")
			r2[2] = mustIngest(2, 2, [][32]byte{r1[2], r1[0], r1[1]}, "r2-2")
			r2[3] = mustIngest(3, 2, [][32]byte{r1[3], r1[1], r1[2]}, "r2-3") // does NOT vote for r1[0]!

			// Round 3 (decision round for r=1):
			// ONLY node 0 links to {r2[0], r2[1], r2[2]} -> ONLY r3[0] is a certificate IsCert(r3[0], r1[0])!
			// Nodes 1, 2, 3 link to {own, ..., r2[3]} so each of them has only 2 votes for r1[0] (< 3 -> NOT a cert for r1[0]!),
			// while all 4 hold a certificate for r1[1].
			// Result at Round 3: slot (r=1, l=0) has 1 cert (< 3) and 1 non-voter (< 3), so TryDirectDecide returns Undecided (⊥)!
			var r3 [4][32]byte
			r3[0] = mustIngest(0, 3, [][32]byte{r2[0], r2[1], r2[2]}, "r3-0-cert")
			r3[1] = mustIngest(1, 3, [][32]byte{r2[1], r2[2], r2[3]}, "r3-1-nocert")
			r3[2] = mustIngest(2, 3, [][32]byte{r2[2], r2[1], r2[3]}, "r3-2-nocert")
			r3[3] = mustIngest(3, 3, [][32]byte{r2[3], r2[1], r2[2]}, "r3-3-nocert")

			if len(decided) != 0 {
				t.Fatalf("expected round 1 to remain undecided at round 3 before indirect anchor, got %d commits", len(decided))
			}

			// Round 4: primary anchor for r=4 is PredefinedProposer(4, 0, 4) = 3!
			// If linkCertToAnchor == true, anchor r4[3] includes r3[0] (the sole certificate for r1[0]).
			// If linkCertToAnchor == false, anchor r4[3] links only to {r3[3], r3[1], r3[2]} (omitting r3[0]!).
			var r4 [4][32]byte
			r4[0] = mustIngest(0, 4, [][32]byte{r3[0], r3[1], r3[2]}, "r4-0")
			r4[1] = mustIngest(1, 4, [][32]byte{r3[1], r3[2], r3[3]}, "r4-1")
			r4[2] = mustIngest(2, 4, [][32]byte{r3[2], r3[1], r3[3]}, "r4-2")
			if linkCertToAnchor {
				r4[3] = mustIngest(3, 4, [][32]byte{r3[3], r3[0], r3[1]}, "r4-3-anchor-with-cert")
			} else {
				r4[3] = mustIngest(3, 4, [][32]byte{r3[3], r3[1], r3[2]}, "r4-3-anchor-without-cert")
			}

			// Rounds 5 and 6: all 4 validators unanimously vote & certify round 4 so anchor r4[3] directly commits at round 6!
			var r5 [4][32]byte
			for i := 0; i < n; i++ {
				parents := [][32]byte{r4[i]}
				for j := 0; j < n; j++ {
					if j != i {
						parents = append(parents, r4[j])
					}
				}
				r5[i] = mustIngest(i, 5, parents, fmt.Sprintf("r5-%d", i))
			}
			for i := 0; i < n; i++ {
				parents := [][32]byte{r5[i]}
				for j := 0; j < n; j++ {
					if j != i {
						parents = append(parents, r5[j])
					}
				}
				mustIngest(i, 6, parents, fmt.Sprintf("r6-%d", i))
			}

			if len(decided) == 0 {
				t.Fatalf("expected round 1 to decide indirectly once round 4 anchor committed at round 6")
			}
			c1 := decided[0]
			if c1.Round != 1 {
				t.Fatalf("expected first commit round = 1, got %d", c1.Round)
			}
			if linkCertToAnchor {
				if c1.ProposerAnchors[0] == nil || c1.ProposerAnchors[0].Hash != r1[0] {
					t.Fatalf("expected indirect Commit(r1[0]), got %v", c1.ProposerAnchors[0])
				}
			} else {
				if c1.ProposerAnchors[0] != nil {
					t.Fatalf("expected indirect Skip for (r=1, l=0), got Commit(%x)", c1.ProposerAnchors[0].Hash[:4])
				}
			}
		})
	}
}

func TestMysticetiByzantineEquivocatingProposerSafety(t *testing.T) {
	const n = 4 // Node 0 is Byzantine equivocator; nodes 1, 2, 3 are honest.
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())

	honestEngines := make([]*Engine, n)
	honestCommits := make([][]RoundCommit, n)
	for i := 1; i < n; i++ {
		idx := i
		honestEngines[i] = NewEngine(int64(i), n, message.ECRBC, message.MVBA, suite[i], nil, logging.NewDiscardLogger())
		honestEngines[i].SetCommitHandler(func(c RoundCommit) {
			honestCommits[idx] = append(honestCommits[idx], c)
		})
	}

	// Byzantine node 0 signs TWO distinct round-1 blocks pA and pB!
	wbA, hA := signTestWireBlock(suite[0], 0, 1, nil, []byte("byz-equiv-A"))
	wbB, hB := signTestWireBlock(suite[0], 0, 1, nil, []byte("byz-equiv-B"))

	// Deliver pB FIRST and pA SECOND to node 1; deliver pA FIRST and pB SECOND to node 2; deliver ONLY pA to node 3!
	_ = honestEngines[1].ingestVerifiedWireBlock(wbB, hB, 0)
	_ = honestEngines[1].ingestVerifiedWireBlock(wbA, hA, 0)

	_ = honestEngines[2].ingestVerifiedWireBlock(wbA, hA, 0)
	_ = honestEngines[2].ingestVerifiedWireBlock(wbB, hB, 0)

	_ = honestEngines[3].ingestVerifiedWireBlock(wbA, hA, 0)

	// Honest nodes 1, 2, 3 propose round 1.
	r1Honest := make([]message.MysticetiWireBlock, n)
	r1Hashes := make([][32]byte, n)
	for i := 1; i < n; i++ {
		r1Honest[i], r1Hashes[i] = signTestWireBlock(suite[i], int64(i), 1, nil, []byte(fmt.Sprintf("honest-r1-%d", i)))
		for dst := 1; dst < n; dst++ {
			_ = honestEngines[dst].ingestVerifiedWireBlock(r1Honest[i], r1Hashes[i], int64(i))
		}
	}

	// Round 2: Node 1 saw pB first so votes pB; Nodes 2 and 3 vote pA; Byzantine node 0 ALSO votes pA -> pA gets 3 votes (0, 2, 3)!
	r2 := make([]message.MysticetiWireBlock, n)
	r2H := make([][32]byte, n)
	r2[0], r2H[0] = signTestWireBlock(suite[0], 0, 2, [][32]byte{hA, r1Hashes[2], r1Hashes[3]}, []byte("byz-r2-voteA"))
	r2[1], r2H[1] = signTestWireBlock(suite[1], 1, 2, [][32]byte{r1Hashes[1], hB, r1Hashes[2]}, []byte("h1-r2-voteB"))
	r2[2], r2H[2] = signTestWireBlock(suite[2], 2, 2, [][32]byte{r1Hashes[2], hA, r1Hashes[1]}, []byte("h2-r2-voteA"))
	r2[3], r2H[3] = signTestWireBlock(suite[3], 3, 2, [][32]byte{r1Hashes[3], hA, r1Hashes[1]}, []byte("h3-r2-voteA"))

	// Node 3 also needs pB before ingesting r2[1] (simulating missing-parent fetch).
	_ = honestEngines[3].ingestVerifiedWireBlock(wbB, hB, 1)
	for i := 0; i < n; i++ {
		for dst := 1; dst < n; dst++ {
			if err := honestEngines[dst].ingestVerifiedWireBlock(r2[i], r2H[i], int64(i)); err != nil {
				t.Fatalf("dst %d ingest r2[%d] failed: %v", dst, i, err)
			}
		}
	}

	// Round 3: All honest nodes 1, 2, 3 reference all 4 round-2 blocks -> each forms IsCert for pA!
	for i := 1; i < n; i++ {
		parents := [][32]byte{r2H[i]}
		for j := 0; j < n; j++ {
			if j != i {
				parents = append(parents, r2H[j])
			}
		}
		wb3, h3 := signTestWireBlock(suite[i], int64(i), 3, parents, []byte(fmt.Sprintf("h%d-r3", i)))
		for dst := 1; dst < n; dst++ {
			if err := honestEngines[dst].ingestVerifiedWireBlock(wb3, h3, int64(i)); err != nil {
				t.Fatalf("dst %d ingest r3[%d] failed: %v", dst, i, err)
			}
		}
	}

	// Verify all honest nodes 1, 2, 3 committed pA (even node 1 which received pB first!) and produced identical block sequences!
	for i := 1; i < n; i++ {
		if len(honestCommits[i]) != 1 {
			t.Fatalf("honest node %d commit count = %d, want 1", i, len(honestCommits[i]))
		}
		if honestCommits[i][0].ProposerAnchors[0] == nil || honestCommits[i][0].ProposerAnchors[0].Hash != hA {
			t.Fatalf("honest node %d failed to commit certified equivocating block pA", i)
		}
	}
	for i := 2; i < n; i++ {
		if !reflect.DeepEqual(honestCommits[1][0].HighestByReplica, honestCommits[i][0].HighestByReplica) {
			t.Fatalf("HighestByReplica mismatch between honest 1 and %d", i)
		}
		if len(honestCommits[1][0].OrderedBlocks) != len(honestCommits[i][0].OrderedBlocks) {
			t.Fatalf("OrderedBlocks len mismatch between honest 1 and %d", i)
		}
		for k := range honestCommits[1][0].OrderedBlocks {
			if !bytes.Equal(honestCommits[1][0].OrderedBlocks[k].Payload, honestCommits[i][0].OrderedBlocks[k].Payload) {
				t.Fatalf("OrderedBlocks[%d] payload mismatch between honest 1 and %d", k, i)
			}
		}
	}
}

func TestMysticetiMissingAncestorSyncPullAndCrashSkip(t *testing.T) {
	const n = 4
	net, _, engines, commits, mu := setupTestEngines(n)

	// Crash validator 3 (f = 1) AND drop direct MYSTICETI_BLOCK messages from validator 2 to validator 1 in rounds 1..2,
	// forcing validator 1 to pull missing ancestors via MYSTICETI_SYNC_REQ / MYSTICETI_SYNC_RESP AND skip crashed proposer 3!
	net.SetOffline(3, true)
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, innerMsg []byte) bool {
		if src == 2 && dst == 1 && proto == message.ECRBC {
			m, err := message.DeserializeMysticetiMessage(innerMsg)
			if err == nil && m.Mtype == message.MYSTICETI_BLOCK && m.Block.Round <= 2 {
				return true
			}
		}
		return false
	})

	live := []int{0, 1, 2}
	for r := 1; r <= 6; r++ {
		for _, i := range live {
			if r > 1 {
				deadline := time.Now().Add(3 * time.Second)
				for {
					_, _, _, ownOK, qOK, _, _, _ := engines[i].RoundStatus(r - 1)
					if ownOK && qOK {
						break
					}
					engines[i].RetryPendingSync(0, 0)
					if time.Now().After(deadline) {
						t.Fatalf("live node %d timed out waiting for round %d quorum (sync pull failed)", i, r-1)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			if _, err := engines[i].ProposeBlock(r, []byte(fmt.Sprintf("live-r%d-n%d", r, i))); err != nil {
				t.Fatalf("live node %d ProposeBlock(r=%d) failed: %v", i, r, err)
			}
		}
	}

	// Wait until all 3 live nodes have decided at least rounds 1..4 (round 3 has secondary proposer 3 crashed, round 4 has primary proposer 3 crashed!).
	deadline := time.Now().Add(3 * time.Second)
	for {
		for _, i := range live {
			engines[i].RetryPendingSync(0, 0)
		}
		mu.Lock()
		ok := true
		for _, i := range live {
			if len(commits[i]) < 4 {
				ok = false
				break
			}
		}
		mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for live nodes to decide rounds 1..4 with crashed proposer 3")
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	for rIdx := 0; rIdx < 4; rIdx++ {
		ref := commits[0][rIdx]
		for _, i := range []int{1, 2} {
			got := commits[i][rIdx]
			if got.Round != ref.Round || len(got.OrderedBlocks) != len(ref.OrderedBlocks) {
				t.Fatalf("round %d commit mismatch on node %d", ref.Round, i)
			}
			for k := range ref.OrderedBlocks {
				if got.OrderedBlocks[k].Hash != ref.OrderedBlocks[k].Hash {
					t.Fatalf("round %d ordered block #%d hash mismatch on node %d", ref.Round, k, i)
				}
			}
		}
	}
}
