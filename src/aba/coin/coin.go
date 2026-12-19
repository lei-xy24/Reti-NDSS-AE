package coin

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	prf "bftlib/src/cryptolib/threshprf"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
)

const (
	ElectionRound   = -1
	MaxAllowedRound = 1024
)

// ElectionRoundForIter returns the distinct negative round index (-1, -2, ...) used for
// per-iteration MVBA leader election Election(r) in epoch-scoped coin instances (FIN Fig. 3 & JUMBO Fig. 9).
func ElectionRoundForIter(iter int) int {
	return ElectionRound - iter
}

type coinKey struct {
	instance int
	round    int
}

type coinEntry struct {
	broadcasted bool
	senders     map[int64]struct{}
	idarr       []int64
	shares      [][]byte
	ready       bool
	bitVal      int
	fullHash    []byte
	done        chan struct{}
}

// Engine manages threshold PRF common-coin generation and share aggregation for a single replica.
type Engine struct {
	nodeID           int64
	n                int
	q                quorum.Params
	crypto           *cryptolib.Crypto
	customStore      *prf.KeyStore
	threshold        int
	mtype            message.TypeOfMessage
	domainPrefix     string
	perEpochInstance bool
	transport        communication.Transport
	log              *logging.Logger
	verbose          bool

	mu             sync.Mutex
	entries        map[coinKey]*coinEntry
	minActiveEpoch int
	instanceStride int
}

func NewEngine(
	nodeID int64,
	n int,
	q quorum.Params,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
	verbose bool,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	return &Engine{
		nodeID:         nodeID,
		n:              n,
		q:              q,
		crypto:         crypto,
		threshold:      q.SQuorumSize(),
		mtype:          message.PRF,
		transport:      transport,
		log:            log,
		verbose:        verbose,
		entries:        make(map[coinKey]*coinEntry),
		instanceStride: n,
	}
}

// SetInstanceStride configures how many ABA/coin instance IDs belong to each epoch for ClearEpoch pruning.
func (e *Engine) SetInstanceStride(stride int) {
	if stride <= 0 {
		return
	}
	e.mu.Lock()
	e.instanceStride = stride
	e.mu.Unlock()
}

// NewHighThresholdEngine creates a (2f+1)-threshold PRF common-coin engine for leader election (Reti-MVBA & Reti-BFT).
func NewHighThresholdEngine(
	nodeID int64,
	n int,
	q quorum.Params,
	store *prf.KeyStore,
	transport communication.Transport,
	log *logging.Logger,
	verbose bool,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	thresh := q.QuorumSize()
	if store != nil && store.Threshold() > 0 {
		thresh = store.Threshold()
	}
	return &Engine{
		nodeID:           nodeID,
		n:                n,
		q:                q,
		customStore:      store,
		threshold:        thresh,
		mtype:            message.PRF_HIGH,
		domainPrefix:     "RETI-HIGH-COIN-V1:",
		perEpochInstance: true,
		transport:        transport,
		log:              log,
		verbose:          verbose,
		entries:          make(map[coinKey]*coinEntry),
	}
}

func (e *Engine) coinInput(instanceID int, roundNum int) []byte {
	if e.domainPrefix == "" {
		return cryptolib.GenCoinInput(instanceID, roundNum)
	}
	buf := make([]byte, len(e.domainPrefix)+16)
	copy(buf, e.domainPrefix)
	binary.BigEndian.PutUint64(buf[len(e.domainPrefix):len(e.domainPrefix)+8], uint64(instanceID))
	binary.BigEndian.PutUint64(buf[len(e.domainPrefix)+8:len(e.domainPrefix)+16], uint64(roundNum))
	return buf
}

func (e *Engine) genShare(input []byte) []byte {
	if e.customStore != nil {
		return e.customStore.ComputeShare(input)
	}
	return e.crypto.GenPRFShare(input)
}

func (e *Engine) verifyShare(input []byte, src int64, share []byte) bool {
	if e.customStore != nil {
		return e.customStore.VerifyShareNode(input, src, share)
	}
	return e.crypto.VerifyPRFShare(input, src, share)
}

func (e *Engine) combineShares(idarr []int64, shares [][]byte) []byte {
	if e.customStore != nil {
		return e.customStore.Combine(idarr, shares)
	}
	return e.crypto.CombinePRFShares(idarr, shares)
}

func (e *Engine) getOrCreateLocked(k coinKey) *coinEntry {
	ent, ok := e.entries[k]
	if !ok {
		ent = &coinEntry{
			senders: make(map[int64]struct{}),
			bitVal:  -1,
			done:    make(chan struct{}),
		}
		e.entries[k] = ent
	}
	return ent
}

func (e *Engine) isStaleLocked(instanceID int, roundNum int) bool {
	if e.minActiveEpoch <= 0 || e.n <= 0 {
		return false
	}
	if e.perEpochInstance || roundNum <= ElectionRound {
		return instanceID < e.minActiveEpoch
	}
	stride := e.instanceStride
	if stride <= 0 {
		stride = e.n
	}
	return instanceID < e.minActiveEpoch*stride
}

// GenCoin computes and broadcasts this replica's threshold PRF share for (instanceID, roundNum) at most once.
func (e *Engine) GenCoin(instanceID int, roundNum int) {
	k := coinKey{instance: instanceID, round: roundNum}

	e.mu.Lock()
	if e.isStaleLocked(instanceID, roundNum) {
		e.mu.Unlock()
		return
	}
	ent := e.getOrCreateLocked(k)
	if ent.broadcasted {
		e.mu.Unlock()
		return
	}
	ent.broadcasted = true
	e.mu.Unlock()

	coinInput := e.coinInput(instanceID, roundNum)
	share := e.genShare(coinInput)
	if len(share) == 0 {
		return
	}
	msg := message.ReplicaMessage{
		Mtype:    e.mtype,
		Instance: instanceID,
		Source:   e.nodeID,
		Round:    roundNum,
		Hash:     coinInput,
		Payload:  share,
	}
	raw, err := msg.Serialize()
	if err != nil {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Coin Error] failed to serialize PRF message: %v", err))
		return
	}
	e.transport.BroadcastCoin(raw)
}

// HandleCoinMsg validates an inbound threshold PRF share and combines at threshold f+1.
func (e *Engine) HandleCoinMsg(rawMsg []byte) {
	m, err := message.DeserializeReplicaMessage(rawMsg)
	if err != nil {
		return
	}
	if m.Mtype != e.mtype {
		return
	}
	if m.Source < 0 || (e.n > 0 && int(m.Source) >= e.n) {
		return
	}
	if m.Round < -MaxAllowedRound || m.Round > MaxAllowedRound {
		return
	}

	e.mu.Lock()
	if e.isStaleLocked(m.Instance, m.Round) {
		e.mu.Unlock()
		return
	}
	k := coinKey{instance: m.Instance, round: m.Round}
	ent := e.getOrCreateLocked(k)
	if ent.ready {
		e.mu.Unlock()
		return
	}
	if _, dup := ent.senders[m.Source]; dup {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	expectedC := e.coinInput(m.Instance, m.Round)
	if !bytes.Equal(m.Hash, expectedC) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Coin Error] mismatched coin hash from node %d for (%d, %d)", m.Source, m.Instance, m.Round))
		return
	}
	if !e.verifyShare(expectedC, m.Source, m.Payload) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Coin Error] invalid PRF share from node %d for (%d, %d)", m.Source, m.Instance, m.Round))
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.isStaleLocked(m.Instance, m.Round) {
		return
	}
	ent = e.getOrCreateLocked(k)
	if ent.ready {
		return
	}
	if _, dup := ent.senders[m.Source]; dup {
		return
	}
	shareCopy := make([]byte, len(m.Payload))
	copy(shareCopy, m.Payload)
	ent.senders[m.Source] = struct{}{}
	ent.idarr = append(ent.idarr, m.Source)
	ent.shares = append(ent.shares, shareCopy)

	threshold := e.threshold
	if threshold <= 0 {
		threshold = e.q.SQuorumSize()
	}
	if len(ent.idarr) >= threshold {
		prfVal := e.combineShares(ent.idarr[:threshold], ent.shares[:threshold])
		if len(prfVal) == 0 {
			return
		}
		h := cryptolib.GenHash(prfVal)
		if len(h) < 8 {
			return
		}
		hCopy := make([]byte, len(h))
		copy(hCopy, h)
		ent.fullHash = hCopy
		ent.bitVal = int(hCopy[1]) & 1
		ent.ready = true
		// Release individual shares once combined.
		ent.idarr = nil
		ent.shares = nil
		close(ent.done)
	}
}

// QueryCoin returns 0 or 1 if ready, or -1 otherwise.
func (e *Engine) QueryCoin(instanceID int, roundNum int) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	ent, ok := e.entries[coinKey{instance: instanceID, round: roundNum}]
	if !ok || !ent.ready {
		return -1
	}
	return ent.bitVal
}

// QueryCoinBytes returns a copy of the 32-byte SHA-256 coin digest if ready, or nil otherwise.
func (e *Engine) QueryCoinBytes(instanceID int, roundNum int) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	ent, ok := e.entries[coinKey{instance: instanceID, round: roundNum}]
	if !ok || !ent.ready || len(ent.fullHash) == 0 {
		return nil
	}
	cp := make([]byte, len(ent.fullHash))
	copy(cp, ent.fullHash)
	return cp
}

// WaitCoinBit broadcasts this replica's share (if not yet sent) and blocks until the 1-bit coin is ready or ctx is cancelled.
func (e *Engine) WaitCoinBit(ctx context.Context, instanceID int, roundNum int) (int, error) {
	e.GenCoin(instanceID, roundNum)

	e.mu.Lock()
	ent := e.getOrCreateLocked(coinKey{instance: instanceID, round: roundNum})
	if ent.ready {
		v := ent.bitVal
		e.mu.Unlock()
		return v, nil
	}
	done := ent.done
	e.mu.Unlock()

	select {
	case <-done:
		return e.QueryCoin(instanceID, roundNum), nil
	case <-ctx.Done():
		return -1, ctx.Err()
	}
}

// WaitCoinBytes broadcasts this replica's share (if not yet sent) and blocks until the full 32-byte coin digest is ready or ctx is cancelled.
func (e *Engine) WaitCoinBytes(ctx context.Context, instanceID int, roundNum int) ([]byte, error) {
	e.GenCoin(instanceID, roundNum)

	e.mu.Lock()
	ent := e.getOrCreateLocked(coinKey{instance: instanceID, round: roundNum})
	if ent.ready {
		cp := make([]byte, len(ent.fullHash))
		copy(cp, ent.fullHash)
		e.mu.Unlock()
		return cp, nil
	}
	done := ent.done
	e.mu.Unlock()

	select {
	case <-done:
		return e.QueryCoinBytes(instanceID, roundNum), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// WaitLeader broadcasts this replica's share and blocks until a uniform random leader in [0, n-1] is revealed.
func (e *Engine) WaitLeader(ctx context.Context, instanceID int, roundNum int) (int, error) {
	digest, err := e.WaitCoinBytes(ctx, instanceID, roundNum)
	if err != nil {
		return -1, err
	}
	if len(digest) < 8 || e.n <= 0 {
		return -1, fmt.Errorf("invalid coin digest or replica count")
	}
	seed := binary.BigEndian.Uint64(digest[:8])
	return int(seed % uint64(e.n)), nil
}

// ClearEpoch prunes all coin states belonging to epochs <= oldEpoch.
func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 || e.n <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if oldEpoch+1 > e.minActiveEpoch {
		e.minActiveEpoch = oldEpoch + 1
	}
	stride := e.instanceStride
	if stride <= 0 {
		stride = e.n
	}
	for k := range e.entries {
		if e.perEpochInstance || k.round <= ElectionRound {
			if k.instance <= oldEpoch {
				delete(e.entries, k)
			}
		} else if k.instance < e.minActiveEpoch*stride {
			delete(e.entries, k)
		}
	}
}
