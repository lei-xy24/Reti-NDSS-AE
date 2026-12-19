package message

import (
	"bytes"
	"testing"

	"github.com/vmihailenco/msgpack"
)

func TestSerializeBatchWithPrefixMatchesMsgpackVerbatim(t *testing.T) {
	largeBatch := make([][]byte, 10000)
	for i := range largeBatch {
		b := make([]byte, 250)
		b[0] = byte(i)
		b[249] = byte(i >> 8)
		largeBatch[i] = b
	}
	cases := [][][]byte{
		nil,
		{},
		{nil, {}, []byte("tx-1"), make([]byte, 250), make([]byte, 400), make([]byte, 70000)},
		largeBatch,
	}

	for idx, tc := range cases {
		want, err := msgpack.Marshal(tc)
		if err != nil {
			t.Fatalf("case %d msgpack.Marshal failed: %v", idx, err)
		}
		got0, err := SerializeBatch(tc)
		if err != nil {
			t.Fatalf("case %d SerializeBatch failed: %v", idx, err)
		}
		if !bytes.Equal(got0, want) {
			t.Fatalf("case %d SerializeBatch mismatch (len %d vs %d)", idx, len(got0), len(want))
		}

		got32, err := SerializeBatchWithPrefix(32, tc)
		if err != nil {
			t.Fatalf("case %d SerializeBatchWithPrefix(32) failed: %v", idx, err)
		}
		if len(got32) != 32+len(want) || !bytes.Equal(got32[32:], want) {
			t.Fatalf("case %d SerializeBatchWithPrefix(32) payload mismatch", idx)
		}

		roundTrip, err := DeserializeBatch(got32[32:])
		if err != nil {
			t.Fatalf("case %d DeserializeBatch failed: %v", idx, err)
		}
		if len(roundTrip) != len(tc) {
			t.Fatalf("case %d roundTrip len=%d, want %d", idx, len(roundTrip), len(tc))
		}
	}
}

func TestDeserializeAPIDSendZeroCopyValueView(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5a}, 4096)
	digest := bytes.Repeat([]byte{0x11}, 32)
	sig := bytes.Repeat([]byte{0x22}, 71)

	for _, mtype := range []TypeOfMessage{APID_OPT_SEND, APID_LAZY_SEND, APID_FAST_SEND} {
		orig := APIDMessage{
			Mtype:  mtype,
			Epoch:  7,
			Source: 2,
			Dealer: 2,
			Digest: digest,
			Value:  payload,
			Sig:    sig,
		}
		wire, err := orig.Serialize()
		if err != nil {
			t.Fatalf("Serialize(%v) failed: %v", mtype, err)
		}
		dec, err := DeserializeAPIDMessage(wire)
		if err != nil {
			t.Fatalf("DeserializeAPIDMessage(%v) failed: %v", mtype, err)
		}
		if !bytes.Equal(dec.Value, payload) || cap(dec.Value) != len(dec.Value) {
			t.Fatalf("unexpected Value content or cap=%d len=%d", cap(dec.Value), len(dec.Value))
		}
		// Verify dec.Value points directly into wire (zero-copy) while Digest and Sig own independent slices.
		dec.Value[0] ^= 0xff
		mutatedInWire := !bytes.Equal(wire, mustSerializeAPID(t, orig))
		dec.Value[0] ^= 0xff
		if !mutatedInWire {
			t.Fatalf("expected SEND Value to sub-slice wire buffer without copying")
		}
		dec.Digest[0] ^= 0xff
		if !bytes.Equal(wire, mustSerializeAPID(t, orig)) {
			t.Fatalf("expected Digest to own independent slice")
		}
	}
}

func mustSerializeAPID(t *testing.T, m APIDMessage) []byte {
	t.Helper()
	b, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
