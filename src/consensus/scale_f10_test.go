package consensus

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"strings"
	"testing"
	"time"
)

// TestAllProtocolsScaleF10N31 verifies all 10 protocols at f = 10 (n = 31, quorum = 21, squorum = 11),
// exercising 4-byte BLS bitmaps, (11, 31) Reed-Solomon erasure coding, 31-leaf non-power-of-two Merkle trees,
// (21, 31) high-threshold coins, and multi-epoch agreement with crashed replicas.
func TestAllProtocolsScaleF10N31(t *testing.T) {
	const n = 31 // f = 10
	const batchSize = 4
	q := quorum.NewParams(n)
	if q.FSize() != 10 || q.QuorumSize() != 21 || q.SQuorumSize() != 11 {
		t.Fatalf("unexpected quorum params for n=31: f=%d q=%d sq=%d", q.FSize(), q.QuorumSize(), q.SQuorumSize())
	}

	// Generate the n=31 cryptographic suite once and clone/reuse read-only keys across protocol subtests.
	baseSuite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())

	cases := []struct {
		name           string
		ctype          ConsensusType
		expectedHeader string
		batchesPerNode int
		minEpochs      int
		crashedNodes   []int
	}{
		{name: "FIN_17_f10", ctype: ProtoConst, expectedHeader: "RBC1:RBC2:RABA", batchesPerNode: 2, minEpochs: 2, crashedNodes: []int{28, 29, 30}},
		{name: "FINNG_18_f10", ctype: FINNG, expectedHeader: "Transmission:avwBRBC:RABA", batchesPerNode: 6, minEpochs: 2, crashedNodes: []int{29, 30}},
		{name: "Dumbo_19_f10", ctype: Dumbo, expectedHeader: "PRBC:CBC_CommitRBC:ABA:TPKE", batchesPerNode: 2, minEpochs: 2, crashedNodes: []int{29, 30}},
		{name: "sDumbo_20_f10", ctype: SDumbo, expectedHeader: "PB:SPB_Election:Vote_Output:TPKE", batchesPerNode: 2, minEpochs: 2, crashedNodes: []int{29, 30}},
		{name: "DumboNG_21_f10", ctype: DumboNG, expectedHeader: "Transmission:SPB_Election:Vote_Output", batchesPerNode: 6, minEpochs: 2, crashedNodes: []int{29, 30}},
		{name: "JUMBO_22_f10", ctype: JUMBO, expectedHeader: "Transmission:APDB_PD:sMVBA:APDB_RC", batchesPerNode: 6, minEpochs: 2, crashedNodes: []int{29, 30}},
		{name: "RetiBFT_24_f10", ctype: RetiBFT, expectedHeader: "Transmission:Election:RA:RABA", batchesPerNode: 4, minEpochs: 4, crashedNodes: []int{29, 30}},
		{name: "SQ_25_f10", ctype: SQ, expectedHeader: "Propose:Election:Exchange:MBA", batchesPerNode: 4, minEpochs: 4, crashedNodes: []int{29, 30}},
		{name: "RetiBFTOpt_26_f10", ctype: RetiBFTOpt, expectedHeader: "Transmission:Election:RA:RABA", batchesPerNode: 4, minEpochs: 4, crashedNodes: []int{29, 30}},
		{name: "Mysticeti_27_f10", ctype: Mysticeti, expectedHeader: "DAGDisseminate:CertPattern:CommitOrder", batchesPerNode: 5, minEpochs: 4, crashedNodes: []int{1, 29, 30}},
		{name: "RetiBFTFast_28_f10", ctype: RetiBFTFast, expectedHeader: "Transmission:Election:RA:RABA", batchesPerNode: 4, minEpochs: 4, crashedNodes: []int{29, 30}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
			defer cancel()

			tmpDir := t.TempDir()
			cfg := buildTestConfig(n, tc.ctype, batchSize, 0)
			cfg.Verbose = true
			cfg.NGPipelineDepth = 2

			net := communication.NewInMemoryNetwork(n)
			loggers := make([]*logging.Logger, n)
			replicas := make([]*Replica, n)
			for i := 0; i < n; i++ {
				idStr := utils.IntToString(i)
				if i == 0 {
					loggers[i] = logging.NewLogger(idStr, tmpDir, 0)
				} else {
					loggers[i] = logging.NewDiscardLogger()
				}
				tr := net.TransportFor(int64(i), baseSuite[i])
				rep, err := NewReplica(ctx, idStr, cfg, baseSuite[i], tr, loggers[i])
				if err != nil {
					t.Fatalf("NewReplica(%d) failed: %v", i, err)
				}
				replicas[i] = rep
				net.Register(int64(i), baseSuite[i], rep)
			}

			crashedSet := make(map[int]bool, len(tc.crashedNodes))
			for _, cid := range tc.crashedNodes {
				crashedSet[cid] = true
				net.SetOffline(int64(cid), true)
			}
			live := make([]int, 0, n-len(tc.crashedNodes))
			for i := 0; i < n; i++ {
				if !crashedSet[i] {
					live = append(live, i)
				}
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

			for s := 1; s <= tc.batchesPerNode; s++ {
				for _, idx := range live {
					batch := make([][]byte, batchSize)
					for b := 0; b < batchSize; b++ {
						batch[b] = []byte(fmt.Sprintf("%s-n%d-s%d-tx%d", tc.name, idx, s, b))
					}
					raw, err := message.SerializeBatch(batch)
					if err != nil {
						t.Fatal(err)
					}
					replicas[idx].HandleClientRequest(true, raw)
				}
			}

			seenTxs := make(map[string]bool)
			nonEmptyEpochs := 0
			for ep := 1; nonEmptyEpochs < tc.minEpochs && ep <= 40; ep++ {
				minOut := 0
				if tc.ctype == ProtoConst || tc.ctype == Dumbo || tc.ctype == SDumbo {
					minOut = q.QuorumSize()
				}
				out := verifyAgreement(t, ctx, replicas, live, ep, minOut)
				for _, req := range out.Requests {
					tx := string(req)
					if seenTxs[tx] {
						t.Fatalf("%s committed duplicate tx %q in epoch %d", tc.name, tx, ep)
					}
					seenTxs[tx] = true
				}
				if len(out.Requests) > 0 {
					nonEmptyEpochs++
				}
				if (tc.ctype == FINNG || tc.ctype == DumboNG || tc.ctype == JUMBO) && nonEmptyEpochs < tc.minEpochs {
					for s := 1; s <= 2; s++ {
						for _, idx := range live {
							batch := make([][]byte, batchSize)
							for b := 0; b < batchSize; b++ {
								batch[b] = []byte(fmt.Sprintf("%s-extra-ep%d-n%d-s%d-tx%d", tc.name, ep, idx, s, b))
							}
							raw, _ := message.SerializeBatch(batch)
							replicas[idx].HandleClientRequest(true, raw)
						}
					}
				}
				if (tc.ctype == ProtoConst || tc.ctype == Dumbo || tc.ctype == SDumbo) &&
					ep >= tc.batchesPerNode {
					break
				}
			}

			if nonEmptyEpochs == 0 || len(seenTxs) == 0 {
				t.Fatalf("%s committed 0 non-empty epochs at n=31", tc.name)
			}

			logDir := filepath.Join(tmpDir, "var", "log", "0")
			entries, err := os.ReadDir(logDir)
			if err != nil {
				t.Fatalf("failed to read node 0 log dir: %v", err)
			}
			var hasBD, hasEva bool
			for _, ent := range entries {
				name := ent.Name()
				full := filepath.Join(logDir, name)
				if strings.HasSuffix(name, "_Error.log") {
					rawErr, _ := os.ReadFile(full)
					t.Fatalf("%s produced Error.log at n=31:\n%s", tc.name, string(rawErr))
				}
				if strings.HasSuffix(name, "_Breakdown.log") {
					rawBD, _ := os.ReadFile(full)
					if strings.Contains(string(rawBD), tc.expectedHeader) {
						hasBD = true
					}
				}
				if strings.HasSuffix(name, "_Eva.log") {
					rawEva, _ := os.ReadFile(full)
					if len(strings.TrimSpace(string(rawEva))) > 0 {
						hasEva = true
					}
				}
			}
			if !hasBD || !hasEva {
				t.Fatalf("%s missing Breakdown.log (%v) or Eva.log (%v) at n=31", tc.name, hasBD, hasEva)
			}
		})
	}
}
