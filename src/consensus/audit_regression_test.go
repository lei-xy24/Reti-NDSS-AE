package consensus

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"bftlib/src/broadcast/pb"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/dag/mysticeti"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuditRegressionsWaitEpochAndFINNGMonotonic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. FIN-NG out-of-order onWBRBCProgress must never regress r.ngCurrent or proposal eligibility.
	cfgNG := buildTestConfig(4, FINNG, 3, 0)
	q := quorum.NewParams(4)
	suite := cryptolib.NewInMemoryCryptoSuite(4, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(4)
	rep, err := NewReplica(ctx, "0", cfgNG, suite[0], net.TransportFor(0, suite[0]), logging.NewDiscardLogger())
	if err != nil {
		t.Fatalf("NewReplica failed: %v", err)
	}
	rep.onWBRBCProgress([]int{1, 1, 1, 0})
	rep.ngMu.Lock()
	_, okBefore := rep.buildFINNGProposalLocked([]int{0, 0, 0, 0})
	rep.ngMu.Unlock()
	if !okBefore {
		t.Fatalf("expected [1,1,1,0] to be eligible")
	}
	rep.onWBRBCProgress([]int{1, 1, 0, 0}) // delayed older snapshot
	rep.ngMu.Lock()
	cur := append([]int(nil), rep.ngCurrent...)
	_, okAfter := rep.buildFINNGProposalLocked([]int{0, 0, 0, 0})
	rep.ngMu.Unlock()
	if cur[0] != 1 || cur[1] != 1 || cur[2] != 1 || cur[3] != 0 {
		t.Fatalf("ngCurrent regressed after older snapshot: %v", cur)
	}
	if !okAfter {
		t.Fatalf("proposal eligibility regressed after older snapshot")
	}

	// 2. WaitEpoch must deliver published outcome even if clearHistory prunes immediately,
	// and return an explicit error (never (nil, nil)) when waiting on an already-pruned epoch.
	errCh := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		rep.mu.Lock()
		ch := make(chan *EpochOutcome, 1)
		rep.outcomeSubs[1] = append(rep.outcomeSubs[1], ch)
		rep.mu.Unlock()
		close(ready)

		select {
		case out, ok := <-ch:
			if !ok || out == nil || out.Epoch != 1 {
				errCh <- fmt.Errorf("subscriber received ok=%v out=%v", ok, out)
				return
			}
			errCh <- nil
		case <-ctx.Done():
			errCh <- ctx.Err()
		}
	}()
	<-ready

	rep.mu.Lock()
	wantOut := &EpochOutcome{Epoch: 1, OutputSize: 1}
	rep.outcomes[1] = wantOut
	rep.notifyOutcomeWaitersLocked(1, wantOut)
	rep.mu.Unlock()
	rep.clearHistory(1)

	if err := <-errCh; err != nil {
		t.Fatalf("concurrent subscriber lost outcome across clearHistory: %v", err)
	}

	outPruned, errPruned := rep.WaitEpoch(ctx, 1)
	if outPruned != nil || errPruned == nil {
		t.Fatalf("WaitEpoch on pruned epoch returned (%v, %v), want (nil, non-nil error)", outPruned, errPruned)
	}
}

func TestAuditRegressionsPBProposeUnblockAndSDumboLagCatchUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	netPB := communication.NewInMemoryNetwork(n)
	pbEng := pb.NewEngine(0, n, "PB-TEST", message.ECRBC, suite[0], netPB.TransportFor(0, suite[0]), logging.NewDiscardLogger())

	// 1. Blocked PB.Propose must return immediately when ClearEpoch prunes that epoch.
	proposeDone := make(chan error, 1)
	go func() {
		_, _, err := pbEng.Propose(ctx, 2, []byte("unvoted-value"), nil)
		proposeDone <- err
	}()
	time.Sleep(25 * time.Millisecond)
	pbEng.ClearEpoch(2)
	select {
	case err := <-proposeDone:
		if err == nil {
			t.Fatalf("expected non-nil error when PB.Propose unblocks on ClearEpoch")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("PB.Propose remained blocked after ClearEpoch")
	}

	// 2. sDumbo (20): lagging node 3 isolated past KeepHistoryEpochs (5) recovers epoch 1 via archived PB shards.
	cfg := buildTestConfig(n, SDumbo, 2, 0)
	net, replicas := startInMemoryCluster(t, ctx, cfg)

	type delayedFrame struct {
		src   int64
		proto message.ProtocolType
		raw   []byte
	}
	var bufMu sync.Mutex
	holdNode3 := true
	var held []delayedFrame
	net.SetDropFilter(func(src, dst int64, proto message.ProtocolType, inner []byte) bool {
		if proto != message.ECRBC || dst != 3 {
			return false
		}
		m, err := message.DeserializePBMessage(inner)
		if err != nil {
			return false
		}
		bufMu.Lock()
		defer bufMu.Unlock()
		if m.Mtype == message.PB_VAL && src == 0 && m.Epoch == 1 {
			return true // Drop sender 0's epoch-1 PB_VAL payload to node 3 to force archived CallHelp/Help recovery!
		}
		if m.Mtype == message.PB_FINAL && holdNode3 {
			cp := make([]byte, len(inner))
			copy(cp, inner)
			held = append(held, delayedFrame{src: src, proto: proto, raw: cp})
			return true
		}
		return false
	})

	const totalEpochs = 7 // > KeepHistoryEpochs (5)
	for ep := 1; ep <= totalEpochs; ep++ {
		for i := 0; i < 3; i++ {
			for b := 0; b < 2; b++ {
				replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("sdumbo-lag-ep%d-n%d-tx%d", ep, i, b)))
			}
		}
	}
	refOutcomes := make(map[int]*EpochOutcome, totalEpochs)
	for ep := 1; ep <= totalEpochs; ep++ {
		refOutcomes[ep] = verifyAgreement(t, ctx, replicas, []int{0, 1, 2}, ep, 3)
	}

	bufMu.Lock()
	holdNode3 = false
	toReplay := append([]delayedFrame(nil), held...)
	held = nil
	bufMu.Unlock()

	for _, f := range toReplay {
		replicas[f.src].transport.SendTo(3, f.proto, f.raw)
	}

	for ep := 1; ep <= totalEpochs; ep++ {
		out3, err := replicas[3].WaitEpoch(ctx, ep)
		if err != nil {
			t.Fatalf("lagging sDumbo replica 3 failed epoch %d: %v", ep, err)
		}
		if !reflect.DeepEqual(out3.Requests, refOutcomes[ep].Requests) {
			t.Fatalf("lagging sDumbo replica 3 requests mismatch at epoch %d", ep)
		}
	}
}

func TestAuditRegressionsFutureEpochBufferFIN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	const n = 4
	const targetEpoch = 34 // > curEpoch(1) + 32
	cfg := buildTestConfig(n, ProtoConst, 1, 0)
	net, replicas := startInMemoryCluster(t, ctx, cfg)

	type delayedFrame struct {
		src   int64
		proto message.ProtocolType
		raw   []byte
	}
	var mu sync.Mutex
	holdThrough33 := true
	var held []delayedFrame
	net.SetDropFilter(func(src, dst int64, proto message.ProtocolType, inner []byte) bool {
		if dst != 3 {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if !holdThrough33 {
			return false
		}
		cp := make([]byte, len(inner))
		copy(cp, inner)
		held = append(held, delayedFrame{src: src, proto: proto, raw: cp})
		return true
	})

	for ep := 1; ep <= 33; ep++ {
		for i := 0; i < 3; i++ {
			replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("fin-ep%d-n%d", ep, i)))
		}
	}
	for ep := 1; ep <= 33; ep++ {
		verifyAgreement(t, ctx, replicas, []int{0, 1, 2}, ep, 1)
	}

	// Open live traffic for epoch 34 BEFORE replaying epochs 1..33 to node 3,
	// so node 3 receives epoch-34 ECRBC frames while still at curEpoch=1.
	mu.Lock()
	holdThrough33 = false
	toReplay := append([]delayedFrame(nil), held...)
	held = nil
	mu.Unlock()

	for i := 0; i < 3; i++ {
		replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("fin-ep34-n%d", i)))
	}
	ref34 := verifyAgreement(t, ctx, replicas, []int{0, 1, 2}, targetEpoch, 1)

	for _, f := range toReplay {
		replicas[f.src].transport.SendTo(3, f.proto, f.raw)
	}

	out3, err := replicas[3].WaitEpoch(ctx, targetEpoch)
	if err != nil {
		t.Fatalf("FIN replica 3 failed to catch up to epoch %d: %v", targetEpoch, err)
	}
	if !reflect.DeepEqual(out3.Requests, ref34.Requests) {
		t.Fatalf("FIN replica 3 epoch %d output mismatch", targetEpoch)
	}
}

func TestAuditRegressionsRetiDelayedHelpAndOfflineTimingPrune(t *testing.T) {
	cases := []struct {
		name     string
		ctype    ConsensusType
		omitSend bool
	}{
		{name: "RetiOpt26_LateSendUpgrade_Lead10", ctype: RetiBFTOpt, omitSend: false},
		{name: "RetiOpt26_OnDemandShardHelp_Lead10", ctype: RetiBFTOpt, omitSend: true},
		{name: "RetiFast28_OnDemandShardHelp_Lead10", ctype: RetiBFTFast, omitSend: true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			const leadEpochs = 10 // > old 8-epoch retention cliff
			net, reps := startInMemoryCluster(t, ctx, buildTestConfig(4, tc.ctype, 1, 0))
			type frame struct {
				src int64
				raw []byte
			}
			var mu sync.Mutex
			var reps1 []frame
			var lateSend []byte
			var issued atomic.Int32
			open := false

			net.SetDropFilter(func(src, dst int64, proto message.ProtocolType, msg []byte) bool {
				if proto != message.MVBA && proto != message.ECRBC && proto != message.RBC {
					return false
				}
				if m, err := message.DeserializeAPIDMessage(msg); err == nil {
					if src == 3 && dst != 3 && m.Instance == 4 &&
						(m.Mtype == message.APID_LAZY_FWD_BOT || m.Mtype == message.APID_FAST_FWD_BOT) {
						issued.Add(1)
					}
					if dst == 3 && m.Epoch == 1 {
						mu.Lock()
						defer mu.Unlock()
						if !open {
							if m.Mtype == message.RETI_REP {
								reps1 = append(reps1, frame{src: src, raw: append([]byte(nil), msg...)})
								return true
							}
							if src == 0 && (m.Mtype == message.APID_LAZY_SEND || m.Mtype == message.APID_FAST_SEND) {
								lateSend = append([]byte(nil), msg...)
								return true
							}
						}
					}
				}
				if m, err := message.DeserializeRAMessage(msg); err == nil && m.Instance == 4 {
					if src == 3 && dst != 3 && (m.Mtype == message.RA_OPT_FRAG_REQ || m.Mtype == message.RA_FAST_FRAG_REQ) {
						issued.Add(1)
					}
				}
				return false
			})

			for i := 0; i < leadEpochs+1; i++ {
				for j := 0; j < 4; j++ {
					reps[j].HandleClientRequest(false, []byte(fmt.Sprintf("%s-n%d-t%d", tc.name, j, i)))
				}
			}

			awaitCond := func(cond func() bool) {
				t.Helper()
				for !cond() {
					select {
					case <-ctx.Done():
						t.Fatal("timed out waiting for delayed-help condition")
					case <-time.After(time.Millisecond):
					}
				}
			}

			awaitCond(func() bool {
				mu.Lock()
				ready := len(lateSend) > 0 && len(reps1) >= 3
				mu.Unlock()
				for i := 0; i < 3; i++ {
					reps[i].ngMu.Lock()
					ready = ready && reps[i].retiConsensusLE >= leadEpochs
					reps[i].ngMu.Unlock()
				}
				return ready
			})

			mu.Lock()
			open = true
			heldReps := reps1
			send0 := lateSend
			mu.Unlock()

			for _, x := range heldReps {
				reps[x.src].transport.SendTo(3, message.MVBA, x.raw)
			}
			awaitCond(func() bool { return issued.Load() > 0 })

			if !tc.omitSend {
				reps[0].transport.SendTo(3, message.ECRBC, send0)
			}

			out, err := reps[3].WaitEpoch(ctx, 1)
			if err != nil || out == nil {
				t.Fatalf("%s slow replica 3 failed to finish epoch 1: out=%v err=%v", tc.name, out, err)
			}
		})
	}

	// Offline node 3 (W[3]=1) must not pin ngSelfSlotStartMs / ngTransDurMs / ngEpochStartMs forever.
	t.Run("OfflinePeerTimingPrune", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		net, reps := startInMemoryCluster(t, ctx, buildTestConfig(4, RetiBFTFast, 1, 0))
		net.SetOffline(3, true)

		for j := 0; j < 3; j++ {
			for i := 1; i <= 18; i++ {
				reps[j].HandleClientRequest(false, []byte(fmt.Sprintf("off-n%d-s%d", j, i)))
			}
		}

		r0 := reps[0]
		for {
			r0.ngMu.Lock()
			le := r0.retiConsensusLE
			w3 := r0.retiW[3]
			_, hasSlot1 := r0.ngSelfSlotStartMs[1]
			_, hasEp1 := r0.ngEpochStartMs[1]
			r0.ngMu.Unlock()
			if le >= 14 {
				if w3 != 1 || hasSlot1 || hasEp1 {
					t.Fatalf("at le=%d W[3]=%d expected slot-1/epoch-1 timing entries pruned: hasSlot1=%v hasEp1=%v",
						le, w3, hasSlot1, hasEp1)
				}
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("stalled at le=%d", le)
			case <-time.After(time.Millisecond):
			}
		}
	})
}

func TestAuditRegressionsSQBoundPullRespAndMysticetiSupportWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. SQ (25): unsolicited SQ_PULL_RESP (no active pull request) must NOT populate PCBW cache.
	cfgSQ := buildTestConfig(4, SQ, 2, 0)
	q := quorum.NewParams(4)
	suite := cryptolib.NewInMemoryCryptoSuite(4, q.SQuorumSize())
	netSQ := communication.NewInMemoryNetwork(4)
	repSQ, err := NewReplica(ctx, "1", cfgSQ, suite[1], netSQ.TransportFor(1, suite[1]), logging.NewDiscardLogger())
	if err != nil {
		t.Fatal(err)
	}
	prop := message.SQBlockProposal{Sender: 0, Epoch: 1, Batch: []byte("unsolicited-batch")}
	rawProp, err := prop.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	sumProp := sha256.Sum256(rawProp)
	resp := message.SQMessage{
		Mtype:      message.SQ_PULL_RESP,
		Epoch:      1,
		StartEpoch: 1,
		Source:     2,
		Leader:     0,
		Chain:      [][]byte{rawProp},
	}
	rawResp, err := resp.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	frameResp, err := message.WrapWithMAC(suite[2], 1, rawResp)
	if err != nil {
		t.Fatal(err)
	}
	repSQ.HandleMVBAMsg(frameResp)
	if _, ok := repSQ.pcbw.GetChainProposals(0, 1, 1, sumProp[:]); ok {
		t.Fatalf("unsolicited SQ_PULL_RESP must be rejected when no matching sqActivePull exists")
	}

	// 2. Mysticeti (27): waitMysticetiPrevRoundReady waits when seen r1 primary has < 2f+1 support votes at r2.
	cfgM := buildTestConfig(4, Mysticeti, 2, 0)
	netM := communication.NewInMemoryNetwork(4)
	repM, err := NewReplica(ctx, "1", cfgM, suite[1], netM.TransportFor(1, suite[1]), logging.NewDiscardLogger())
	if err != nil {
		t.Fatal(err)
	}
	signAndIngest := func(author int64, round int, parents [][32]byte) [32]byte {
		wb := message.MysticetiWireBlock{Author: author, Round: round, Parents: parents}
		h := wb.ComputeHash()
		wb.Sig = suite[author].ECDSA().Sign(mysticeti.FormatBlockSigPayload(author, round, h))
		msg := message.MysticetiMessage{Mtype: message.MYSTICETI_BLOCK, Source: author, Block: wb}
		raw, err := msg.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		frame, err := message.WrapWithMAC(suite[author], repM.id, raw)
		if err != nil {
			t.Fatal(err)
		}
		repM.HandleECRBCMsg(frame)
		return h
	}
	r1 := make([][32]byte, 4)
	for i := 0; i < 4; i++ {
		r1[i] = signAndIngest(int64(i), 1, nil)
	}
	// Round 2: authors 1, 2, 3 present (ownPrevReady && quorumReady && allProposersPresent), only author 1 supports r1[0].
	_ = signAndIngest(1, 2, [][32]byte{r1[1], r1[0], r1[2]})
	_ = signAndIngest(2, 2, [][32]byte{r1[2], r1[1], r1[3]})
	_ = signAndIngest(3, 2, [][32]byte{r1[3], r1[2], r1[1]})

	start := time.Now()
	if !repM.waitMysticetiPrevRoundReady(2, 120*time.Millisecond) {
		t.Fatalf("waitMysticetiPrevRoundReady returned false")
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("expected waitMysticetiPrevRoundReady to wait >=100ms when r1 primary has only 1 support vote, elapsed=%v", elapsed)
	}
}

func TestAuditRegressionsDumboAndRetiFastPhaseBoundaries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Verify Dumbo (19) Breakdown.log phases sum to Eva with 0 gap (W-marshaling counted in CBC_CommitRBC).
	tmpDir := t.TempDir()
	cfg := buildTestConfig(4, Dumbo, 4, 0)
	cfg.Verbose = true
	cfg.SleepTimer = 40

	q := quorum.NewParams(4)
	suite := cryptolib.NewInMemoryCryptoSuite(4, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(4)
	loggers := make([]*logging.Logger, 4)
	replicas := make([]*Replica, 4)
	for i := 0; i < 4; i++ {
		idStr := utils.IntToString(i)
		loggers[i] = logging.NewLogger(idStr, tmpDir, 0)
		rep, err := NewReplica(ctx, idStr, cfg, suite[i], net.TransportFor(int64(i), suite[i]), loggers[i])
		if err != nil {
			t.Fatal(err)
		}
		replicas[i] = rep
		net.Register(int64(i), suite[i], rep)
	}
	for _, rep := range replicas {
		rep.Start()
	}
	defer func() {
		for _, rep := range replicas {
			rep.Stop()
		}
		for _, lg := range loggers {
			lg.Close()
		}
	}()

	for i := 0; i < 4; i++ {
		for b := 0; b < 4; b++ {
			replicas[i].HandleClientRequest(false, []byte(fmt.Sprintf("dumbo-gap-n%d-b%d", i, b)))
		}
	}
	verifyAgreement(t, ctx, replicas, []int{0, 1, 2, 3}, 1, 3)

	logDir := filepath.Join(tmpDir, "var", "log", "0")
	evaMatches, _ := filepath.Glob(filepath.Join(logDir, "*_Eva.log"))
	bdMatches, _ := filepath.Glob(filepath.Join(logDir, "*_Breakdown.log"))
	if len(evaMatches) == 0 || len(bdMatches) == 0 {
		t.Fatalf("missing Dumbo Eva/Breakdown logs in %s", logDir)
	}
	evaBytes, _ := os.ReadFile(evaMatches[0])
	bdBytes, _ := os.ReadFile(bdMatches[0])

	evaFields := strings.Fields(strings.TrimSpace(string(evaBytes)))
	bdRe := regexp.MustCompile(`PRBC:CBC_CommitRBC:ABA:TPKE (\d+) (\d+) (\d+) (\d+)`)
	m2 := bdRe.FindStringSubmatch(string(bdBytes))
	if len(evaFields) < 7 || len(m2) != 5 {
		t.Fatalf("unexpected Dumbo log lines:\neva=%s\nbd=%s", strings.TrimSpace(string(evaBytes)), strings.TrimSpace(string(bdBytes)))
	}
	evaMs, _ := strconv.Atoi(evaFields[6])
	sumMs := 0
	for k := 1; k <= 4; k++ {
		v, _ := strconv.Atoi(m2[k])
		sumMs += v
	}
	if evaMs != sumMs {
		t.Fatalf("Dumbo Eva=%d != sum(PRBC+CBC_CommitRBC+ABA+TPKE)=%d", evaMs, sumMs)
	}
}
