package pb

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"
)

const (
	minArchivedPBEpochs = 64
	maxArchivedPBEpochs = 512
	maxArchivedPBBytes  = 256 * 1024 * 1024 // 256 MiB archive budget for slow-peer CallHelp/Help
)

type pbKey struct {
	epoch  int
	sender int64
}

type archivedPBValue struct {
	valHash        []byte
	value          []byte
	cachedHelpRoot []byte
	cachedHelpFrag []byte
}

type pbState struct {
	gotVal           bool
	valHash          []byte
	value            []byte
	proof            []byte
	voteShares       map[int64][]byte
	lockQC           *bls.QC
	lockReady        chan struct{}
	cleared          bool
	clearedCh        chan struct{}
	finalHandled     bool
	finalHash        []byte
	finalQC          *bls.QC
	pull             *pullState
	cachedHelpRoot   []byte
	cachedHelpFrag   []byte
}

func newPBState() *pbState {
	return &pbState{
		voteShares: make(map[int64][]byte),
		lockReady:  make(chan struct{}),
		clearedCh:  make(chan struct{}),
	}
}

type ValidatorFunc func(epoch int, sender int64, value []byte, proof []byte) bool
type FinalHandlerFunc func(epoch int, sender int64, valHash []byte, value []byte, qc *bls.QC)

// QCMode selects the signature scheme used for 1-chain (2f+1) PB / CBC quorum certificates.
type QCMode int

const (
	// QCModeKOSKBLS uses KOSK BLS12-381 multi-signatures with optimistic aggregation.
	QCModeKOSKBLS QCMode = iota
	// QCModeECDSA uses concatenated (2f+1) individual ECDSA signatures verified per share/QC (sDumbo paper).
	QCModeECDSA
	// QCModeThresholdBLS uses Boldyreva's (2f+1, n) Shamir threshold BLS signature with per-share verification and Lagrange interpolation (Dumbo CCS '20 CBC).
	QCModeThresholdBLS
)

// Engine implements 1-chain (2f+1) Provable Broadcast (sDumbo Alg. 6) and Consistent Broadcast (Dumbo Alg. 6).
type Engine struct {
	nodeID    int64
	n         int
	domain    string
	proto     message.ProtocolType
	q         quorum.Params
	qcMode    QCMode
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	mu               sync.Mutex
	validator        ValidatorFunc
	onFinal          FinalHandlerFunc
	states           map[pbKey]*pbState
	archived         map[pbKey]*archivedPBValue
	archivedByEpoch  map[int][]pbKey
	archivedMinEpoch int
	archivedBytes    int64
	abandonedEpoch   map[int]bool
	minActiveEpoch   int
}

func NewEngine(
	nodeID int64,
	n int,
	domain string,
	proto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *Engine {
	return NewEngineWithMode(nodeID, n, domain, proto, QCModeKOSKBLS, crypto, transport, log)
}

func NewEngineWithMode(
	nodeID int64,
	n int,
	domain string,
	proto message.ProtocolType,
	mode QCMode,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	return &Engine{
		nodeID:         nodeID,
		n:              n,
		domain:         domain,
		proto:          proto,
		q:              quorum.NewParams(n),
		qcMode:         mode,
		crypto:         crypto,
		transport:      transport,
		log:            log,
		states:          make(map[pbKey]*pbState),
		archived:        make(map[pbKey]*archivedPBValue),
		archivedByEpoch: make(map[int][]pbKey),
		abandonedEpoch:  make(map[int]bool),
	}
}

func (e *Engine) signPayload(payload []byte) []byte {
	if e.crypto == nil {
		return nil
	}
	switch e.qcMode {
	case QCModeECDSA:
		ecdsaKS := e.crypto.ECDSA()
		if ecdsaKS == nil {
			return nil
		}
		return ecdsaKS.Sign(payload)
	case QCModeThresholdBLS:
		blsKS := e.crypto.BLS()
		if blsKS == nil {
			return nil
		}
		return blsKS.ThreshSignShare(e.q.QuorumSize(), payload)
	default:
		blsKS := e.crypto.BLS()
		if blsKS == nil {
			return nil
		}
		return blsKS.Sign(payload)
	}
}

// VerifyQC verifies a (2f+1) PB / CBC quorum certificate according to the configured QCMode.
func (e *Engine) VerifyQC(epoch int, sender int64, hash []byte, qc *bls.QC) bool {
	if e.crypto == nil || qc == nil || len(hash) == 0 {
		return false
	}
	signPayload := bls.FormatPBMsg(e.domain, epoch, 0, sender, 1, hash)
	switch e.qcMode {
	case QCModeECDSA:
		ecdsaKS := e.crypto.ECDSA()
		return ecdsaKS != nil && ecdsaKS.VerifyConcatenatedQC(e.n, signPayload, e.q.QuorumSize(), qc)
	case QCModeThresholdBLS:
		blsKS := e.crypto.BLS()
		return blsKS != nil && blsKS.ThreshVerifyQC(e.q.QuorumSize(), signPayload, qc)
	default:
		blsKS := e.crypto.BLS()
		return blsKS != nil && blsKS.VerifyQC(signPayload, e.q.QuorumSize(), qc)
	}
}

func (e *Engine) SetValidator(fn ValidatorFunc) {
	e.mu.Lock()
	e.validator = fn
	e.mu.Unlock()
}

func (e *Engine) SetFinalHandler(fn FinalHandlerFunc) {
	e.mu.Lock()
	e.onFinal = fn
	e.mu.Unlock()
}

func (e *Engine) getOrCreateLocked(k pbKey) *pbState {
	st, ok := e.states[k]
	if !ok {
		st = newPBState()
		e.states[k] = st
	}
	return st
}

// AbandonEpoch stops voting in any PB instance belonging to epoch ep (sDumbo Alg. 6 line 16).
func (e *Engine) AbandonEpoch(ep int) {
	e.mu.Lock()
	e.abandonedEpoch[ep] = true
	e.mu.Unlock()
}

// Propose broadcasts (Value, epoch, value, proof) as sender nodeID and waits for a (2f+1) lock QC.
func (e *Engine) Propose(ctx context.Context, epoch int, value []byte, proof []byte) ([]byte, *bls.QC, error) {
	if len(value) == 0 {
		return nil, nil, fmt.Errorf("empty PB input value")
	}
	valHash := cryptolib.GenHash(value)
	valCopy := make([]byte, len(value))
	copy(valCopy, value)
	var proofCopy []byte
	if len(proof) > 0 {
		proofCopy = make([]byte, len(proof))
		copy(proofCopy, proof)
	}

	k := pbKey{epoch: epoch, sender: e.nodeID}
	e.mu.Lock()
	if e.minActiveEpoch > 0 && epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, nil, fmt.Errorf("stale PB epoch %d", epoch)
	}
	st := e.getOrCreateLocked(k)
	if !st.gotVal {
		st.gotVal = true
		st.valHash = valHash
		st.value = valCopy
		st.proof = proofCopy
	}
	readyCh := st.lockReady
	clearedCh := st.clearedCh
	e.mu.Unlock()

	msg := message.PBMessage{
		Mtype:  message.PB_VAL,
		Domain: e.domain,
		Epoch:  epoch,
		Source: e.nodeID,
		Sender: e.nodeID,
		Hash:   valHash,
		Value:  valCopy,
		Proof:  proofCopy,
	}
	raw, err := msg.Serialize()
	if err != nil {
		return nil, nil, err
	}
	e.transport.Broadcast(e.proto, raw)

	// Also handle own PB_VAL locally so sender contributes its own vote share cleanly.
	e.HandlePBMessage(msg)

	select {
	case <-readyCh:
		e.mu.Lock()
		qc := st.lockQC.Clone()
		h := make([]byte, len(st.valHash))
		copy(h, st.valHash)
		e.mu.Unlock()
		return h, qc, nil
	case <-clearedCh:
		return nil, nil, fmt.Errorf("PB epoch %d cleared before lock quorum", epoch)
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

// MulticastFinal diffuses (Final, epoch, sender=nodeID, valHash, [value], qc) across all replicas.
func (e *Engine) MulticastFinal(epoch int, includeValue bool, value []byte, valHash []byte, qc *bls.QC) {
	var valField []byte
	if includeValue && len(value) > 0 {
		valField = make([]byte, len(value))
		copy(valField, value)
	}
	msg := message.PBMessage{
		Mtype:  message.PB_FINAL,
		Domain: e.domain,
		Epoch:  epoch,
		Source: e.nodeID,
		Sender: e.nodeID,
		Hash:   valHash,
		Value:  valField,
		QC:     qc.Clone(),
	}
	raw, err := msg.Serialize()
	if err != nil {
		return
	}
	e.transport.Broadcast(e.proto, raw)
	e.HandlePBMessage(msg)
}

// GetStoredValue returns a copy of the locally received value for (epoch, sender) if its hash matches expectedHash (or expectedHash is empty).
func (e *Engine) GetStoredValue(epoch int, sender int64, expectedHash []byte) ([]byte, bool) {
	k := pbKey{epoch: epoch, sender: sender}
	e.mu.Lock()
	defer e.mu.Unlock()
	if st, ok := e.states[k]; ok && len(st.value) > 0 {
		if len(expectedHash) == 0 || bytes.Equal(st.valHash, expectedHash) {
			cp := make([]byte, len(st.value))
			copy(cp, st.value)
			return cp, true
		}
	}
	if arch, ok := e.archived[k]; ok && len(arch.value) > 0 {
		if len(expectedHash) == 0 || bytes.Equal(arch.valHash, expectedHash) {
			cp := make([]byte, len(arch.value))
			copy(cp, arch.value)
			return cp, true
		}
	}
	return nil, false
}

// StoreRecoveredValue records a value recovered via CallHelp/Help after digest verification.
func (e *Engine) StoreRecoveredValue(epoch int, sender int64, value []byte) {
	if len(value) == 0 {
		return
	}
	h := cryptolib.GenHash(value)
	cp := make([]byte, len(value))
	copy(cp, value)

	e.mu.Lock()
	if e.minActiveEpoch > 0 && epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st := e.getOrCreateLocked(pbKey{epoch: epoch, sender: sender})
	st.gotVal = true
	st.valHash = h
	st.value = cp
	st.notifyPullReadyIfMatchedLocked()
	e.mu.Unlock()
}

func (e *Engine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializePBMessage(env.Msg)
	if err != nil {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid PB MAC from node %d", msg.Source))
		return
	}
	e.HandlePBMessage(msg)
}

func (e *Engine) HandlePBMessage(msg message.PBMessage) {
	if msg.Domain != e.domain || msg.Epoch <= 0 {
		return
	}
	if msg.Source < 0 || int(msg.Source) >= e.n || msg.Sender < 0 || int(msg.Sender) >= e.n {
		return
	}

	switch msg.Mtype {
	case message.PB_VAL:
		e.handleVal(msg)
	case message.PB_VOTE:
		e.handleVote(msg)
	case message.PB_FINAL:
		e.handleFinal(msg)
	case message.DATA_HELP_REQ:
		e.handleHelpReq(msg)
	case message.DATA_HELP_RESP:
		e.handleHelpResp(msg)
	}
}

func (e *Engine) handleVal(msg message.PBMessage) {
	if msg.Source != msg.Sender || len(msg.Value) == 0 {
		return
	}
	computedHash := cryptolib.GenHash(msg.Value)
	if len(msg.Hash) > 0 && !bytes.Equal(computedHash, msg.Hash) {
		return
	}

	e.mu.Lock()
	if (e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch) || e.abandonedEpoch[msg.Epoch] {
		e.mu.Unlock()
		return
	}
	k := pbKey{epoch: msg.Epoch, sender: msg.Sender}
	st := e.getOrCreateLocked(k)
	if st.gotVal && msg.Sender != e.nodeID {
		e.mu.Unlock()
		return
	}
	validator := e.validator
	e.mu.Unlock()

	if validator != nil && !validator(msg.Epoch, msg.Sender, msg.Value, msg.Proof) {
		return
	}

	signPayload := bls.FormatPBMsg(e.domain, msg.Epoch, 0, msg.Sender, 1, computedHash)
	share := e.signPayload(signPayload)
	if len(share) == 0 {
		return
	}

	e.mu.Lock()
	if (e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch) || e.abandonedEpoch[msg.Epoch] {
		e.mu.Unlock()
		return
	}
	st = e.getOrCreateLocked(k)
	if !st.gotVal {
		valCopy := make([]byte, len(msg.Value))
		copy(valCopy, msg.Value)
		st.gotVal = true
		st.valHash = computedHash
		st.value = valCopy
		if len(msg.Proof) > 0 {
			st.proof = make([]byte, len(msg.Proof))
			copy(st.proof, msg.Proof)
		}
		st.notifyPullReadyIfMatchedLocked()
	} else if !bytes.Equal(st.valHash, computedHash) {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	voteMsg := message.PBMessage{
		Mtype:    message.PB_VOTE,
		Domain:   e.domain,
		Epoch:    msg.Epoch,
		Source:   e.nodeID,
		Sender:   msg.Sender,
		Hash:     computedHash,
		SigShare: share,
	}
	if msg.Sender == e.nodeID {
		e.handleVote(voteMsg)
		return
	}
	raw, err := voteMsg.Serialize()
	if err != nil {
		return
	}
	e.transport.SendTo(msg.Sender, e.proto, raw)
}

func (e *Engine) handleVote(msg message.PBMessage) {
	if msg.Sender != e.nodeID || len(msg.Hash) == 0 || len(msg.SigShare) == 0 || e.crypto == nil {
		return
	}
	switch e.qcMode {
	case QCModeECDSA:
		if e.crypto.ECDSA() == nil {
			return
		}
	case QCModeThresholdBLS:
		if len(msg.SigShare) != bls.SigSize || e.crypto.BLS() == nil {
			return
		}
	default:
		blsKS := e.crypto.BLS()
		if len(msg.SigShare) != bls.SigSize || blsKS == nil || blsKS.IsBlocked(msg.Source) {
			return
		}
	}

	k := pbKey{epoch: msg.Epoch, sender: e.nodeID}
	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st := e.getOrCreateLocked(k)
	if st.lockQC != nil {
		e.mu.Unlock()
		return
	}
	if st.gotVal && !bytes.Equal(st.valHash, msg.Hash) {
		e.mu.Unlock()
		return
	}
	if _, dup := st.voteShares[msg.Source]; dup {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	votePayload := bls.FormatPBMsg(e.domain, msg.Epoch, 0, e.nodeID, 1, msg.Hash)
	if e.qcMode == QCModeECDSA {
		if !e.crypto.ECDSA().Verify(msg.Source, votePayload, msg.SigShare) {
			return
		}
	} else if e.qcMode == QCModeThresholdBLS {
		if !e.crypto.BLS().ThreshVerifyShare(e.q.QuorumSize(), msg.Source, votePayload, msg.SigShare) {
			return
		}
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st = e.getOrCreateLocked(k)
	if st.lockQC != nil {
		e.mu.Unlock()
		return
	}
	if st.gotVal && !bytes.Equal(st.valHash, msg.Hash) {
		e.mu.Unlock()
		return
	}
	if _, dup := st.voteShares[msg.Source]; dup {
		e.mu.Unlock()
		return
	}
	shCopy := make([]byte, len(msg.SigShare))
	copy(shCopy, msg.SigShare)
	st.voteShares[msg.Source] = shCopy

	if !st.gotVal || len(st.voteShares) < e.q.QuorumSize() {
		e.mu.Unlock()
		return
	}
	sharesSnap := make(map[int64][]byte, len(st.voteShares))
	for id, s := range st.voteShares {
		sharesSnap[id] = s
	}
	valHash := make([]byte, len(st.valHash))
	copy(valHash, st.valHash)
	e.mu.Unlock()

	signPayload := bls.FormatPBMsg(e.domain, msg.Epoch, 0, e.nodeID, 1, valHash)
	var (
		qc      *bls.QC
		evicted []int64
		ok      bool
	)
	switch e.qcMode {
	case QCModeECDSA:
		qc, ok = e.crypto.ECDSA().ConcatenateQC(e.n, e.q.QuorumSize(), sharesSnap)
	case QCModeThresholdBLS:
		qc, ok = e.crypto.BLS().ThreshCombine(e.q.QuorumSize(), signPayload, sharesSnap)
	default:
		qc, evicted, ok = e.crypto.BLS().TryAggregateQC(signPayload, e.q.QuorumSize(), sharesSnap)
	}

	e.mu.Lock()
	st = e.getOrCreateLocked(k)
	for _, bad := range evicted {
		delete(st.voteShares, bad)
	}
	if ok && st.lockQC == nil {
		st.lockQC = qc
		st.voteShares = nil
		close(st.lockReady)
	}
	e.mu.Unlock()
}

func (e *Engine) handleFinal(msg message.PBMessage) {
	if msg.QC == nil || len(msg.Hash) == 0 {
		return
	}
	if len(msg.Value) > 0 && !bytes.Equal(cryptolib.GenHash(msg.Value), msg.Hash) {
		return
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	k := pbKey{epoch: msg.Epoch, sender: msg.Sender}
	st := e.getOrCreateLocked(k)
	if st.finalHandled {
		e.mu.Unlock()
		return
	}
	validator := e.validator
	onFinal := e.onFinal
	e.mu.Unlock()

	if len(msg.Value) > 0 && validator != nil && !validator(msg.Epoch, msg.Sender, msg.Value, msg.Proof) {
		return
	}

	if !e.VerifyQC(msg.Epoch, msg.Sender, msg.Hash, msg.QC) {
		return
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st = e.getOrCreateLocked(k)
	if st.finalHandled {
		e.mu.Unlock()
		return
	}
	st.finalHandled = true
	st.finalHash = make([]byte, len(msg.Hash))
	copy(st.finalHash, msg.Hash)
	st.finalQC = msg.QC.Clone()
	if len(msg.Value) > 0 && !st.gotVal {
		st.gotVal = true
		st.valHash = st.finalHash
		st.value = make([]byte, len(msg.Value))
		copy(st.value, msg.Value)
		st.notifyPullReadyIfMatchedLocked()
	}
	var valOut []byte
	if len(st.value) > 0 && bytes.Equal(st.valHash, st.finalHash) {
		valOut = make([]byte, len(st.value))
		copy(valOut, st.value)
	}
	hashOut := make([]byte, len(st.finalHash))
	copy(hashOut, st.finalHash)
	qcOut := st.finalQC.Clone()
	e.mu.Unlock()

	if onFinal != nil {
		onFinal(msg.Epoch, msg.Sender, hashOut, valOut, qcOut)
	}
}

func (e *Engine) dropArchivedEpochLocked(ep int) {
	keys, ok := e.archivedByEpoch[ep]
	if !ok {
		return
	}
	for _, k := range keys {
		if arch, exists := e.archived[k]; exists {
			e.archivedBytes -= int64(len(arch.value) + len(arch.cachedHelpFrag))
			delete(e.archived, k)
		}
	}
	if e.archivedBytes < 0 {
		e.archivedBytes = 0
	}
	delete(e.archivedByEpoch, ep)
}

func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if oldEpoch+1 > e.minActiveEpoch {
		e.minActiveEpoch = oldEpoch + 1
	}
	for ep := range e.abandonedEpoch {
		if ep <= oldEpoch {
			delete(e.abandonedEpoch, ep)
		}
	}
	for k, st := range e.states {
		if k.epoch <= oldEpoch {
			if st != nil {
				if !st.cleared {
					st.cleared = true
					close(st.clearedCh)
				}
				if st.gotVal && len(st.value) > 0 && len(st.valHash) > 0 {
					if _, exists := e.archived[k]; !exists {
						e.archived[k] = &archivedPBValue{
							valHash:        st.valHash,
							value:          st.value,
							cachedHelpRoot: st.cachedHelpRoot,
							cachedHelpFrag: st.cachedHelpFrag,
						}
						e.archivedByEpoch[k.epoch] = append(e.archivedByEpoch[k.epoch], k)
						e.archivedBytes += int64(len(st.value) + len(st.cachedHelpFrag))
						if e.archivedMinEpoch == 0 || k.epoch < e.archivedMinEpoch {
							e.archivedMinEpoch = k.epoch
						}
					}
				}
			}
			delete(e.states, k)
		}
	}

	hardCutoff := oldEpoch - maxArchivedPBEpochs
	softCutoff := oldEpoch - minArchivedPBEpochs
	if e.archivedMinEpoch > 0 {
		for e.archivedMinEpoch <= hardCutoff || (e.archivedMinEpoch <= softCutoff && e.archivedBytes > maxArchivedPBBytes) {
			e.dropArchivedEpochLocked(e.archivedMinEpoch)
			e.archivedMinEpoch++
		}
		if len(e.archived) == 0 {
			e.archivedMinEpoch = 0
			e.archivedBytes = 0
		}
	}
}
