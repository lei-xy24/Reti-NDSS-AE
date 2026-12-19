package smvba

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
	"testing"
	"time"
)

type smvbaNodeAdapter struct {
	eng *Engine
}

func (a *smvbaNodeAdapter) HandleClientRequest(bool, []byte) {}
func (a *smvbaNodeAdapter) HandleRBCMsg([]byte)              {}
func (a *smvbaNodeAdapter) HandleECRBCMsg([]byte)            {}
func (a *smvbaNodeAdapter) HandleMVBAMsg(raw []byte)         { a.eng.HandleMsg(raw) }
func (a *smvbaNodeAdapter) HandleABAMsg([]byte)              {}
func (a *smvbaNodeAdapter) HandlePRFMsg([]byte)              {}

func TestSMVBAShortcutAndSlowPathViewChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	engines := make([]*Engine, n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		eng := NewEngine(ctx, int64(i), n, suite[i], tr, logging.NewDiscardLogger())
		engines[i] = eng
		net.Register(int64(i), suite[i], &smvbaNodeAdapter{eng: eng})
	}

	// Subtest 1: Normal 0-step shortcut fast-path (instance 1).
	t.Run("FastPathShortcut", func(t *testing.T) {
		var wg sync.WaitGroup
		results := make([][]byte, n)
		for i := 0; i < n; i++ {
			id := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				val, err := engines[id].ProposeAndWait(ctx, 1, []byte(fmt.Sprintf("valid-prop-%d", id)), func(v []byte) bool {
					return bytes.HasPrefix(v, []byte("valid-prop-"))
				})
				if err != nil {
					t.Errorf("node %d ProposeAndWait(1) failed: %v", id, err)
					return
				}
				results[id] = val
			}()
		}
		wg.Wait()
		for i := 1; i < n; i++ {
			if !bytes.Equal(results[0], results[i]) {
				t.Fatalf("agreement mismatch: %q vs %q", results[0], results[i])
			}
		}
	})

	// Subtest 2: Force slow-path PreVote/Vote & view-change R=1 -> R=2!
	// In view 1 of instance 2, drop SMVBA_FIN from whatever leader Election(2, 1) picks,
	// forcing ALL replicas to miss the shortcut and execute PreVote -> Vote (either deciding via 2f+1 Vote-Yes
	// or advancing cleanly to View 2 via UnLocked / Yes lock proof!).
	t.Run("ForcedSlowPathAndViewChange", func(t *testing.T) {
		// Pre-compute which leader Election(2, 1) will elect so we can drop ALL view-1 SPB2 & FIN from that leader,
		// guaranteeing 0 nodes get Lock for that leader in View 1 => 2f+1 PreVote(No) => 2f+1 Vote(No) => View 2!
		coinMsg := cryptolib.GenHash([]byte("probe")) // unused
		_ = coinMsg
		shares := make(map[int64][]byte, 3)
		for i := 0; i < 3; i++ {
			shares[int64(i)] = suite[i].BLS().CoinSignShare([]byte("SMVBA-COIN:\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x01"))
		}
		_, view1Leader, _, ok := suite[0].BLS().TryCombineCoin([]byte("SMVBA-COIN:\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x01"), shares)
		if !ok {
			t.Fatalf("failed to pre-evaluate view 1 leader")
		}

		net.SetDropFilter(func(src int64, _ int64, proto message.ProtocolType, inner []byte) bool {
			if proto != message.MVBA || int(src) != view1Leader {
				return false
			}
			m, err := message.DeserializeSMVBAMessage(inner)
			if err != nil {
				return false
			}
			// Drop View-1 SPB messages from view1Leader so nobody has Lock or Finish for view1Leader in View 1!
			if m.Instance == 2 && m.View == 1 && (m.Mtype == message.SMVBA_SPB_VAL || m.Mtype == message.SMVBA_FIN) {
				return true
			}
			return false
		})
		defer net.SetDropFilter(nil)

		var wg sync.WaitGroup
		results := make([][]byte, n)
		for i := 0; i < n; i++ {
			id := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				val, err := engines[id].ProposeAndWait(ctx, 2, []byte(fmt.Sprintf("valid-v2-prop-%d", id)), func(v []byte) bool {
					return bytes.HasPrefix(v, []byte("valid-v2-prop-"))
				})
				if err != nil {
					t.Errorf("node %d ProposeAndWait(2) failed: %v", id, err)
					return
				}
				results[id] = val
			}()
		}
		wg.Wait()
		for i := 1; i < n; i++ {
			if !bytes.Equal(results[0], results[i]) {
				t.Fatalf("slow-path view-change agreement mismatch: %q vs %q", results[0], results[i])
			}
		}
	})
}
