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
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAllProtocolsBreakdownEvaAndCleanNormalLogs(t *testing.T) {
	cases := []struct {
		name            string
		ctype           ConsensusType
		expectedHeader  string
		expectedNumbers int
		batchesPerNode  int
	}{
		{name: "FIN_17", ctype: ProtoConst, expectedHeader: "RBC1:RBC2:RABA", expectedNumbers: 3, batchesPerNode: 2},
		{name: "FINNG_18", ctype: FINNG, expectedHeader: "Transmission:avwBRBC:RABA", expectedNumbers: 3, batchesPerNode: 6},
		{name: "Dumbo_19", ctype: Dumbo, expectedHeader: "PRBC:CBC_CommitRBC:ABA:TPKE", expectedNumbers: 4, batchesPerNode: 2},
		{name: "sDumbo_20", ctype: SDumbo, expectedHeader: "PB:SPB_Election:Vote_Output:TPKE", expectedNumbers: 4, batchesPerNode: 2},
		{name: "DumboNG_21", ctype: DumboNG, expectedHeader: "Transmission:SPB_Election:Vote_Output", expectedNumbers: 3, batchesPerNode: 6},
		{name: "JUMBO_22", ctype: JUMBO, expectedHeader: "Transmission:APDB_PD:sMVBA:APDB_RC", expectedNumbers: 4, batchesPerNode: 6},
		{name: "RetiBFT_24", ctype: RetiBFT, expectedHeader: "Transmission:Election:RA:RABA", expectedNumbers: 4, batchesPerNode: 3},
		{name: "SQ_25", ctype: SQ, expectedHeader: "Propose:Election:Exchange:MBA", expectedNumbers: 4, batchesPerNode: 3},
		{name: "RetiBFTOpt_26", ctype: RetiBFTOpt, expectedHeader: "Transmission:Election:RA:RABA", expectedNumbers: 4, batchesPerNode: 3},
		{name: "Mysticeti_27", ctype: Mysticeti, expectedHeader: "DAGDisseminate:CertPattern:CommitOrder", expectedNumbers: 3, batchesPerNode: 3},
		{name: "RetiBFTFast_28", ctype: RetiBFTFast, expectedHeader: "Transmission:Election:RA:RABA", expectedNumbers: 4, batchesPerNode: 3},
	}

	bannedSpam := []string{
		"Handling coin share",
		"Sending bval",
		"Sending aux",
		"Sending biased aux",
		"ECRBC delivered request",
		"RBC delivered request",
		"WRBC delivered hash",
		"Accepted WRBC SEND",
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			const n = 4
			const batchSize = 3
			tmpDir := t.TempDir()

			cfg := buildTestConfig(n, tc.ctype, batchSize, 0)
			cfg.Verbose = true
			cfg.SleepTimer = 60 // Ensure Breakdown.log is emitted even when phases finish in < 60 ms!
			cfg.NGPipelineDepth = 2

			q := quorum.NewParams(n)
			suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
			net := communication.NewInMemoryNetwork(n)

			loggers := make([]*logging.Logger, n)
			replicas := make([]*Replica, n)
			for i := 0; i < n; i++ {
				idStr := utils.IntToString(i)
				loggers[i] = logging.NewLogger(idStr, tmpDir, 0)
				tr := net.TransportFor(int64(i), suite[i])
				rep, err := NewReplica(ctx, idStr, cfg, suite[i], tr, loggers[i])
				if err != nil {
					t.Fatalf("NewReplica(%d) failed: %v", i, err)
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

			totalWantTxs := n * tc.batchesPerNode * batchSize
			for s := 1; s <= tc.batchesPerNode; s++ {
				for i := 0; i < n; i++ {
					batch := make([][]byte, batchSize)
					for b := 0; b < batchSize; b++ {
						batch[b] = []byte(fmt.Sprintf("%s-node%d-slot%d-tx%d", tc.name, i, s, b))
					}
					raw, err := message.SerializeBatch(batch)
					if err != nil {
						t.Fatal(err)
					}
					replicas[i].HandleClientRequest(true, raw)
				}
			}

			live := []int{0, 1, 2, 3}
			committedTxs := 0
			nonEmptyEpochs := 0
			for ep := 1; ep <= 30; ep++ {
				out := verifyAgreement(t, ctx, replicas, live, ep, 0)
				committedTxs += len(out.Requests)
				if len(out.Requests) > 0 {
					nonEmptyEpochs++
				}
				if tc.ctype == ProtoConst || tc.ctype == Dumbo || tc.ctype == SDumbo {
					if ep >= tc.batchesPerNode {
						break
					}
				} else if tc.ctype == FINNG || tc.ctype == DumboNG || tc.ctype == JUMBO {
					// NG protocols stream continuously; if epoch 1 already absorbed the initial burst, feed 2 fresh batches so epoch 2 runs.
					if nonEmptyEpochs >= 2 {
						break
					}
					for s := 1; s <= 2; s++ {
						for i := 0; i < n; i++ {
							batch := make([][]byte, batchSize)
							for b := 0; b < batchSize; b++ {
								batch[b] = []byte(fmt.Sprintf("%s-extra-ep%d-node%d-s%d-tx%d", tc.name, ep, i, s, b))
							}
							raw, _ := message.SerializeBatch(batch)
							replicas[i].HandleClientRequest(true, raw)
						}
					}
				} else if committedTxs >= totalWantTxs {
					break
				}
			}
			if committedTxs == 0 {
				t.Fatalf("%s committed 0 transactions", tc.name)
			}

			// Verify Breakdown.log, Eva.log, Normal.log, and absence of Error.log on replica 0.
			logDir := filepath.Join(tmpDir, "var", "log", "0")
			entries, err := os.ReadDir(logDir)
			if err != nil {
				t.Fatalf("failed to read log dir %s: %v", logDir, err)
			}

			var bdPath, evaPath, normPath, errPath string
			for _, ent := range entries {
				name := ent.Name()
				full := filepath.Join(logDir, name)
				switch {
				case strings.HasSuffix(name, "_Breakdown.log"):
					bdPath = full
				case strings.HasSuffix(name, "_Eva.log"):
					evaPath = full
				case strings.HasSuffix(name, "_Normal.log"):
					normPath = full
				case strings.HasSuffix(name, "_Error.log"):
					errPath = full
				}
			}

			if errPath != "" {
				rawErr, _ := os.ReadFile(errPath)
				t.Fatalf("%s produced unexpected Error.log:\n%s", tc.name, string(rawErr))
			}
			if bdPath == "" {
				t.Fatalf("%s did not produce Breakdown.log in %s", tc.name, logDir)
			}
			if evaPath == "" {
				t.Fatalf("%s did not produce Eva.log in %s", tc.name, logDir)
			}
			if normPath == "" {
				t.Fatalf("%s did not produce Normal.log in %s", tc.name, logDir)
			}

			rawBD, err := os.ReadFile(bdPath)
			if err != nil {
				t.Fatal(err)
			}
			bdLines := nonEmptyLines(string(rawBD))
			if len(bdLines) == 0 {
				t.Fatalf("%s Breakdown.log is empty", tc.name)
			}
			for _, line := range bdLines {
				// Standard log.LstdFlags prepends "YYYY/MM/DD HH:MM:SS ".
				fields := strings.Fields(line)
				if len(fields) != 2+1+tc.expectedNumbers {
					t.Fatalf("%s unexpected Breakdown.log line format %q (got %d fields, want %d)",
						tc.name, line, len(fields), 3+tc.expectedNumbers)
				}
				if fields[2] != tc.expectedHeader {
					t.Fatalf("%s Breakdown.log header = %q, want %q", tc.name, fields[2], tc.expectedHeader)
				}
				for k := 0; k < tc.expectedNumbers; k++ {
					v, convErr := strconv.ParseInt(fields[3+k], 10, 64)
					if convErr != nil || v < 0 {
						t.Fatalf("%s invalid Breakdown.log duration %q in line %q", tc.name, fields[3+k], line)
					}
				}
			}

			rawEva, err := os.ReadFile(evaPath)
			if err != nil {
				t.Fatal(err)
			}
			evaLines := nonEmptyLines(string(rawEva))
			if len(evaLines) == 0 {
				t.Fatalf("%s Eva.log is empty", tc.name)
			}
			if len(evaLines) != len(bdLines) {
				t.Fatalf("%s Eva.log line count (%d) != Breakdown.log line count (%d)", tc.name, len(evaLines), len(bdLines))
			}
			for rowIdx, line := range evaLines {
				fields := strings.Fields(line)
				if len(fields) != 2+7 {
					t.Fatalf("%s unexpected Eva.log line %q", tc.name, line)
				}
				// Verify unified non-residence stage latency: Eva.log e2eLatency aligns with Breakdown.log stage sum.
				if tc.ctype == FINNG || tc.ctype == DumboNG || tc.ctype == JUMBO ||
					tc.ctype == RetiBFT || tc.ctype == RetiBFTOpt || tc.ctype == RetiBFTFast || tc.ctype == SQ {
					evaLat, convErr := strconv.ParseInt(fields[6], 10, 64)
					if convErr != nil {
						t.Fatalf("%s invalid Eva.log latency in %q", tc.name, line)
					}
					bdFields := strings.Fields(bdLines[rowIdx])
					var bdSum int64
					for k := 0; k < tc.expectedNumbers; k++ {
						v, _ := strconv.ParseInt(bdFields[3+k], 10, 64)
						bdSum += v
					}
					diff := evaLat - bdSum
					if diff < 0 {
						diff = -diff
					}
					if diff > 2 {
						t.Fatalf("%s row %d Eva.log latency (%d ms) diverges from non-residence Breakdown sum (%d ms)",
							tc.name, rowIdx, evaLat, bdSum)
					}
				}
			}

			rawNorm, err := os.ReadFile(normPath)
			if err != nil {
				t.Fatal(err)
			}
			normText := string(rawNorm)
			for _, spam := range bannedSpam {
				if strings.Contains(normText, spam) {
					t.Fatalf("%s Normal.log still contains redundant spam %q", tc.name, spam)
				}
			}
			if !strings.Contains(normText, "ends with") {
				t.Fatalf("%s Normal.log missing key epoch summary milestone:\n%s", tc.name, normText)
			}
		})
	}
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			out = append(out, ln)
		}
	}
	return out
}
