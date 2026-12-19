package message

import (
	"encoding/binary"
	"fmt"
	"bftlib/src/cryptolib"
	pb "bftlib/src/proto/proto/communication"

	"github.com/vmihailenco/msgpack"
)

type ReplicaMessage struct {
	Mtype    TypeOfMessage
	Instance int
	Source   int64
	Hash     []byte
	Payload  []byte
	Value    int
	Maj      int
	Round    int
	Epoch    int
}

type WRBCMessage struct {
	Mtype    TypeOfMessage
	Instance int
	Source   int64
	Hash     []byte
	Value    []int
	Epoch    int
}

type WBRBCMessage struct {
	Mtype           TypeOfMessage
	Source          int64
	BroadcastSender int64
	Slot            int
	Hash            []byte
	Root            []byte
	Payload         []byte
}

type FragMessage struct {
	RawData      []byte
	MerkleBranch [][]byte
}

type MessageWithSignature struct {
	Msg []byte
	Sig []byte
}

type ClientRequest struct {
	Type pb.MessageType
	ID   int64
	OP   []byte
	TS   int64
}

func (r *ReplicaMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(r)
}

func DeserializeReplicaMessage(input []byte) (ReplicaMessage, error) {
	var m ReplicaMessage
	err := msgpack.Unmarshal(input, &m)
	return m, err
}

func (r *WRBCMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(r)
}

func DeserializeWRBCMessage(input []byte) (WRBCMessage, error) {
	var m WRBCMessage
	err := msgpack.Unmarshal(input, &m)
	return m, err
}

func (r *WBRBCMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(r)
}

func DeserializeWBRBCMessage(input []byte) (WBRBCMessage, error) {
	var m WBRBCMessage
	err := msgpack.Unmarshal(input, &m)
	return m, err
}

func (r *FragMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(r)
}

func DeserializeFragMessage(input []byte) (FragMessage, error) {
	var m FragMessage
	err := msgpack.Unmarshal(input, &m)
	return m, err
}

func (r *MessageWithSignature) Serialize() ([]byte, error) {
	return msgpack.Marshal(r)
}

func DeserializeMessageWithSignature(input []byte) (MessageWithSignature, error) {
	if len(input) > 5 && input[0] == 'M' && input[1] == 'A' && input[2] == 'C' && input[3] == 1 {
		sigLen := int(input[4])
		if len(input) > 5+sigLen {
			return MessageWithSignature{
				Sig: input[5 : 5+sigLen],
				Msg: input[5+sigLen:],
			}, nil
		}
		return MessageWithSignature{}, fmt.Errorf("truncated binary MessageWithSignature")
	}
	var m MessageWithSignature
	err := msgpack.Unmarshal(input, &m)
	return m, err
}

func (r *ClientRequest) Serialize() ([]byte, error) {
	return msgpack.Marshal(r)
}

func SerializeBatch(items [][]byte) ([]byte, error) {
	return SerializeBatchWithPrefix(0, items)
}

// SerializeBatchWithPrefix encodes items into canonical MessagePack [][]byte format preceded by
// prefixLen uninitialized header bytes in a single exact-size allocation (zero buffer growth or copy).
func SerializeBatchWithPrefix(prefixLen int, items [][]byte) ([]byte, error) {
	if prefixLen < 0 {
		return nil, fmt.Errorf("invalid negative prefixLen %d", prefixLen)
	}
	if items == nil {
		out := make([]byte, prefixLen+1)
		out[prefixLen] = 0xc0
		return out, nil
	}
	m := len(items)
	wireLen := 1
	if m >= 16 && m <= 0xffff {
		wireLen = 3
	} else if m > 0xffff {
		wireLen = 5
	}
	for _, it := range items {
		if it == nil {
			wireLen++
			continue
		}
		k := len(it)
		switch {
		case k <= 0xff:
			wireLen += 2 + k
		case k <= 0xffff:
			wireLen += 3 + k
		default:
			wireLen += 5 + k
		}
	}

	out := make([]byte, prefixLen+wireLen)
	off := prefixLen
	switch {
	case m < 16:
		out[off] = byte(0x90 | m)
		off++
	case m <= 0xffff:
		out[off] = 0xdc
		binary.BigEndian.PutUint16(out[off+1:off+3], uint16(m))
		off += 3
	default:
		out[off] = 0xdd
		binary.BigEndian.PutUint32(out[off+1:off+5], uint32(m))
		off += 5
	}

	for _, it := range items {
		if it == nil {
			out[off] = 0xc0
			off++
			continue
		}
		k := len(it)
		switch {
		case k <= 0xff:
			out[off] = 0xc4
			out[off+1] = byte(k)
			off += 2
		case k <= 0xffff:
			out[off] = 0xc5
			binary.BigEndian.PutUint16(out[off+1:off+3], uint16(k))
			off += 3
		default:
			out[off] = 0xc6
			binary.BigEndian.PutUint32(out[off+1:off+5], uint32(k))
			off += 5
		}
		copy(out[off:off+k], it)
		off += k
	}
	return out, nil
}

func DeserializeBatch(input []byte) ([][]byte, error) {
	var items [][]byte
	err := msgpack.Unmarshal(input, &items)
	return items, err
}

// WrapWithMAC signs innerMsg for destination dest using pairwise HMAC and frames it in a single
// zero-reflection binary envelope: ['M','A','C',1][1B sigLen][sig][innerMsg].
func WrapWithMAC(crypto *cryptolib.Crypto, dest int64, innerMsg []byte) ([]byte, error) {
	sig, err := crypto.GenMAC(dest, innerMsg)
	if err != nil {
		return nil, err
	}
	if len(sig) > 255 {
		env := MessageWithSignature{Msg: innerMsg, Sig: sig}
		return env.Serialize()
	}
	out := make([]byte, 5+len(sig)+len(innerMsg))
	out[0], out[1], out[2], out[3] = 'M', 'A', 'C', 1
	out[4] = byte(len(sig))
	copy(out[5:5+len(sig)], sig)
	copy(out[5+len(sig):], innerMsg)
	return out, nil
}
