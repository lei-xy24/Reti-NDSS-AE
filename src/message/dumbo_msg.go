package message

import (
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"

	"github.com/vmihailenco/msgpack"
)

// UnwrapMAC decodes a binary or msgpack MessageWithSignature envelope with zero payload copy on the fast path.
func UnwrapMAC(raw []byte) (MessageWithSignature, bool) {
	env, err := DeserializeMessageWithSignature(raw)
	if err != nil || len(env.Msg) == 0 {
		return MessageWithSignature{}, false
	}
	return env, true
}

func VerifyEnvelopeMAC(crypto *cryptolib.Crypto, source int64, env MessageWithSignature) bool {
	if crypto == nil {
		return false
	}
	return crypto.VerifyMAC(source, env.Msg, env.Sig)
}

// PBMessage carries Provable Broadcast / Consistent Broadcast / PRBC / CallHelp messages.
type PBMessage struct {
	Mtype    TypeOfMessage
	Domain   string
	Epoch    int
	Instance int
	View     int
	Step     int
	Source   int64
	Sender   int64
	Hash     []byte
	Root     []byte
	Value    []byte
	Proof    []byte
	SigShare []byte
	QC       *bls.QC
	Missing  []int
}

func (m *PBMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(m)
}

func DeserializePBMessage(input []byte) (PBMessage, error) {
	var m PBMessage
	err := msgpack.Unmarshal(input, &m)
	return m, err
}

// SMVBAMessage carries Speeding-MVBA (sMVBA) SPB, FIN, Done+Coin, PreVote, Vote, and Halt messages.
type SMVBAMessage struct {
	Mtype     TypeOfMessage
	Instance  int // MVBA identifier (e.g. epoch or encoded (epoch, attempt))
	View      int // View R >= 1
	Step      int // SPB step 1 or 2
	Source    int64
	Sender    int64 // SPB designated sender or elected leader l
	VoteYes   bool
	Hash      []byte
	Value     []byte
	Proof     []byte  // Serialized SPBViewProof (CheckValue witness pi) or PB1 QC
	QC1       *bls.QC // Lock QC (sigma_1) or PreVote-No QC (sigma_PN)
	QC2       *bls.QC // Finish QC (sigma_2)
	SigShare  []byte  // Partial vote share (PB vote, rho_{pn}, rho_2, rho_{vn})
	CoinShare []byte  // (n, 2f+1) threshold BLS coin share piggybacked on Done
}

func (m *SMVBAMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(m)
}

func DeserializeSMVBAMessage(input []byte) (SMVBAMessage, error) {
	var m SMVBAMessage
	err := msgpack.Unmarshal(input, &m)
	return m, err
}

// QCBroadcastMessage carries multi-shot QC-chained broadcast proposals, votes, tail notifications, and RS pulls.
type QCBroadcastMessage struct {
	Mtype           TypeOfMessage
	Source          int64
	BroadcastSender int64
	Slot            int
	Digest          []byte
	PrevDigest      []byte
	PrevQC          *bls.QC
	QC              *bls.QC
	SigShare        []byte
	Root            []byte
	Payload         []byte
}

func (m *QCBroadcastMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(m)
}

func DeserializeQCBroadcastMessage(input []byte) (QCBroadcastMessage, error) {
	var m QCBroadcastMessage
	err := msgpack.Unmarshal(input, &m)
	return m, err
}

// APDBMessage carries Asynchronous Provable Dispersal Broadcast (PD + RC) messages for JUMBO.
type APDBMessage struct {
	Mtype    TypeOfMessage
	Instance int // encoded (epoch, attempt) or epoch
	Source   int64
	Dealer   int64
	Root     []byte
	Shard    []byte
	Branch   [][]byte
	SigShare []byte
}

func (m *APDBMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(m)
}

func DeserializeAPDBMessage(input []byte) (APDBMessage, error) {
	var m APDBMessage
	err := msgpack.Unmarshal(input, &m)
	return m, err
}
