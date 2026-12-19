package ecrbc

import (
	"bytes"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
	"testing"
	"time"
)

func TestErasureCodingFramingAndTrailingZeros(t *testing.T) {
	configs := [][2]int{
		{2, 4},  // f=1, n=4
		{3, 7},  // f=2, n=7
		{4, 10}, // f=3, n=10
	}
	payloads := [][]byte{
		{},
		{0x00},
		{0x42, 0x00, 0x00, 0x00},
		bytes.Repeat([]byte{0xab, 0x00}, 17),
		[]byte("hello FIN constant-time ACS with arbitrary length 53!!"),
		append(bytes.Repeat([]byte("tx"), 125), 0x00, 0x00),
	}

	for _, cfg := range configs {
		k, n := cfg[0], cfg[1]
		for pIdx, orig := range payloads {
			shards, ok := ErasureEncoding(orig, k, n)
			if !ok || len(shards) != n {
				t.Fatalf("ErasureEncoding failed for (k=%d,n=%d) payload #%d", k, n, pIdx)
			}
			partial := make([][]byte, n)
			for i := n - k; i < n; i++ {
				partial[i] = shards[i]
			}
			reconstructedShards, decoded, ok := DecodeData(partial, k, n)
			if !ok {
				t.Fatalf("DecodeData failed for (k=%d,n=%d) payload #%d", k, n, pIdx)
			}
			if !bytes.Equal(decoded, orig) {
				t.Fatalf("Decoded payload mismatch for (k=%d,n=%d) payload #%d: got len=%d (%x), want len=%d (%x)",
					k, n, pIdx, len(decoded), decoded, len(orig), orig)
			}
			for i := 0; i < n; i++ {
				if !bytes.Equal(reconstructedShards[i], shards[i]) {
					t.Fatalf("Reconstructed shard %d mismatch for (k=%d,n=%d)", i, k, n)
				}
			}
		}
	}
}

type ecrbcTestHandler struct {
	eng *Engine
}

func (h *ecrbcTestHandler) HandleClientRequest(bool, []byte) {}
func (h *ecrbcTestHandler) HandleRBCMsg([]byte)              {}
func (h *ecrbcTestHandler) HandleECRBCMsg(raw []byte)        { h.eng.HandleMsg(raw) }
func (h *ecrbcTestHandler) HandleMVBAMsg([]byte)             {}
func (h *ecrbcTestHandler) HandleABAMsg([]byte)              {}
func (h *ecrbcTestHandler) HandlePRFMsg([]byte)              {}

func TestECRBCTotalityWhenSendDropped(t *testing.T) {
	const n = 4
	q := quorum.NewParams(n)
	suite := cryptolib.NewInMemoryCryptoSuite(n, q.SQuorumSize())
	net := communication.NewInMemoryNetwork(n)

	// Drop RBC_SEND from sender 0 to replica 1: replica 1 must still reconstruct and deliver via ECHO/READY shards!
	net.SetDropFilter(func(src int64, dst int64, proto message.ProtocolType, innerMsg []byte) bool {
		if proto == message.ECRBC && src == 0 && dst == 1 {
			m, err := message.DeserializeReplicaMessage(innerMsg)
			if err == nil && m.Mtype == message.RBC_SEND {
				return true
			}
		}
		return false
	})

	engines := make([]*Engine, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		tr := net.TransportFor(int64(i), suite[i])
		eng := NewEngine(int64(i), n, suite[i], tr, logging.NewDiscardLogger(), false)
		eng.SetDeliveryHandler(func(epoch int, instanceID int, payload []byte) {
			if epoch == 1 && instanceID == 4 {
				wg.Done()
			}
		})
		engines[i] = eng
		net.Register(int64(i), suite[i], &ecrbcTestHandler{eng: eng})
	}

	wantPayload := []byte("Cachin-Tessaro erasure-coded RBC payload with trailing null\x00\x00")
	engines[0].Start(1, 4, wantPayload)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ECRBC timed out waiting for 4-node delivery with dropped SEND")
	}

	for i := 0; i < n; i++ {
		got := engines[i].QueryReq(4)
		if !bytes.Equal(got, wantPayload) {
			t.Fatalf("replica %d payload mismatch: got %q, want %q", i, got, wantPayload)
		}
	}
}
