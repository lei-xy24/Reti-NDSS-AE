package message

import (
	"github.com/vmihailenco/msgpack"
)

// MBAMessage encodes signature-free Multivalued Byzantine Agreement messages (MR17 / SQ).
type MBAMessage struct {
	Mtype    TypeOfMessage `msgpack:"t"`
	Instance int           `msgpack:"i"`
	Source   int64         `msgpack:"s"`
	IsBot    bool          `msgpack:"b,omitempty"`
	Value    []byte        `msgpack:"v,omitempty"`
}

func (m *MBAMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(m)
}

func DeserializeMBAMessage(b []byte) (MBAMessage, error) {
	var m MBAMessage
	err := msgpack.Unmarshal(b, &m)
	return m, err
}

// PCBWHashItem represents an echoed or confirmed (epoch, proposer, hash) tuple in SQ_h (Fig. 9 & Fig. 13).
type PCBWHashItem struct {
	Epoch    int    `msgpack:"e"`
	Proposer int    `msgpack:"p"`
	Hash     []byte `msgpack:"h"`
}

// SQBlockProposal wraps one epoch's transaction batch for a sender in SQ_h with Section 5 batch-processing hash chain.
type SQBlockProposal struct {
	Sender   int64  `msgpack:"s"`
	Epoch    int    `msgpack:"e"`
	PrevHash []byte `msgpack:"ph,omitempty"`
	Batch    []byte `msgpack:"b,omitempty"`
}

func (p *SQBlockProposal) Serialize() ([]byte, error) {
	return msgpack.Marshal(p)
}

func DeserializeSQBlockProposal(b []byte) (SQBlockProposal, error) {
	var p SQBlockProposal
	err := msgpack.Unmarshal(b, &p)
	return p, err
}

// SQMessage encodes PCBW_PROPOSE, SQ_SEND (Exchange), and SQ_PULL_REQ/RESP wire messages.
type SQMessage struct {
	Mtype      TypeOfMessage  `msgpack:"t"`
	Epoch      int            `msgpack:"e"`
	Source     int64          `msgpack:"s"`
	Leader     int            `msgpack:"l,omitempty"`
	StartEpoch int            `msgpack:"se,omitempty"`
	IsBot      bool           `msgpack:"bt,omitempty"`
	Hash       []byte         `msgpack:"h,omitempty"`
	Proposal   []byte         `msgpack:"p,omitempty"`
	Chain      [][]byte       `msgpack:"ch,omitempty"`
	EH         []PCBWHashItem `msgpack:"eh,omitempty"`
	CH         []PCBWHashItem `msgpack:"cf,omitempty"`
}

func (m *SQMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(m)
}

func DeserializeSQMessage(b []byte) (SQMessage, error) {
	var m SQMessage
	err := msgpack.Unmarshal(b, &m)
	return m, err
}
