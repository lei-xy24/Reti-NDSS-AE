package ckpsmvba

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/hbbft"
	"bftlib/src/broadcast/pb"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sort"
	"sync"

	"github.com/vmihailenco/msgpack"
)

const cbcDomain = "CKPS-CBC"

type cbcCertEntry struct {
	Sender int64
	Hash   []byte
	QC     *bls.QC
}

type commitList struct {
	Entries []cbcCertEntry
}

type rbcCommitSlot struct {
	validatedRaw  map[string][]byte
	validatedList map[string]*commitList
	echos         map[string]map[int64]struct{}
	readys        map[string]map[int64]struct{}
	echoSent      bool
	readySent     bool
	delivered     bool
}

func newRBCCommitSlot() *rbcCommitSlot {
	return &rbcCommitSlot{
		validatedRaw:  make(map[string][]byte),
		validatedList: make(map[string]*commitList),
		echos:         make(map[string]map[int64]struct{}),
		readys:        make(map[string]map[int64]struct{}),
	}
}

type ckpsEpoch struct {
	knownCerts       map[int64]*cbcCertEntry
	recoveredValues  map[int64][]byte
	commitStarted    bool
	commitRBC        map[int64]*rbcCommitSlot
	deliveredCommits map[int64]map[int64]bool // commitSender -> set of CBC senders included
	respBroadcasted  map[int64]bool
	startMs          int64
	commitDoneMs     int64
}

func newCKPSEpoch() *ckpsEpoch {
	return &ckpsEpoch{
		knownCerts:       make(map[int64]*cbcCertEntry),
		recoveredValues:  make(map[int64][]byte),
		commitRBC:        make(map[int64]*rbcCommitSlot),
		deliveredCommits: make(map[int64]map[int64]bool),
		respBroadcasted:  make(map[int64]bool),
	}
}

type PredicateFunc func(epoch int, value []byte) bool

// Engine implements CKPS01 Multi-Valued Validated Byzantine Agreement (Dumbo2 Fig. 4):
// CBC -> Commit-list RBC -> (f+1) random permutation pi -> sequential HBBFT ABA.
type Engine struct {
	ctx        context.Context
	nodeID     int64
	n          int
	q          quorum.Params
	crypto     *cryptolib.Crypto
	transport  communication.Transport
	cbc        *pb.Engine
	coin       *coin.Engine
	aba        *hbbft.Engine
	validateFn PredicateFunc
	log        *logging.Logger

	mu             sync.Mutex
	cond           *sync.Cond
	epochs         map[int]*ckpsEpoch
	minActiveEpoch int
}

func NewEngine(
	ctx context.Context,
	nodeID int64,
	n int,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	coinEngine *coin.Engine,
	abaEngine *hbbft.Engine,
	validateFn PredicateFunc,
	log *logging.Logger,
) *Engine {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	cbcEng := pb.NewEngineWithMode(nodeID, n, cbcDomain, message.MVBA, pb.QCModeThresholdBLS, crypto, transport, log)
	e := &Engine{
		ctx:        ctx,
		nodeID:     nodeID,
		n:          n,
		q:          quorum.NewParams(n),
		crypto:     crypto,
		transport:  transport,
		cbc:        cbcEng,
		coin:       coinEngine,
		aba:        abaEngine,
		validateFn: validateFn,
		log:        log,
		epochs:     make(map[int]*ckpsEpoch),
	}
	e.cond = sync.NewCond(&e.mu)

	cbcEng.SetValidator(func(epoch int, _ int64, value []byte, _ []byte) bool {
		if e.validateFn == nil {
			return true
		}
		return e.validateFn(epoch, value)
	})
	cbcEng.SetFinalHandler(e.onCBCFinal)
	return e
}

func (e *Engine) getEpochLocked(ep int) *ckpsEpoch {
	st, ok := e.epochs[ep]
	if !ok {
		st = newCKPSEpoch()
		e.epochs[ep] = st
	}
	return st
}

func (e *Engine) getCommitSlotLocked(est *ckpsEpoch, sender int64) *rbcCommitSlot {
	sl, ok := est.commitRBC[sender]
	if !ok {
		sl = newRBCCommitSlot()
		est.commitRBC[sender] = sl
	}
	return sl
}

func (e *Engine) onCBCFinal(ep int, sender int64, valHash []byte, value []byte, qc *bls.QC) {
	var toSendCommit []byte

	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est := e.getEpochLocked(ep)
	if _, exists := est.knownCerts[sender]; !exists {
		hCopy := make([]byte, len(valHash))
		copy(hCopy, valHash)
		est.knownCerts[sender] = &cbcCertEntry{
			Sender: sender,
			Hash:   hCopy,
			QC:     qc.Clone(),
		}
	}
	if len(value) > 0 {
		if _, exists := est.recoveredValues[sender]; !exists {
			vCopy := make([]byte, len(value))
			copy(vCopy, value)
			est.recoveredValues[sender] = vCopy
		}
	}

	if !est.commitStarted && len(est.knownCerts) >= e.q.QuorumSize() {
		est.commitStarted = true
		ids := make([]int64, 0, len(est.knownCerts))
		for id := range est.knownCerts {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		cl := commitList{Entries: make([]cbcCertEntry, 0, e.q.QuorumSize())}
		for i := 0; i < e.q.QuorumSize(); i++ {
			c := est.knownCerts[ids[i]]
			cl.Entries = append(cl.Entries, cbcCertEntry{
				Sender: c.Sender,
				Hash:   c.Hash,
				QC:     c.QC.Clone(),
			})
		}
		if raw, err := msgpack.Marshal(cl); err == nil {
			toSendCommit = raw
		}
	}
	e.cond.Broadcast()
	e.mu.Unlock()

	if len(toSendCommit) > 0 {
		e.startCommitRBC(ep, toSendCommit)
	}
}

func (e *Engine) startCommitRBC(ep int, rawCommit []byte) {
	h := cryptolib.GenHash(rawCommit)
	msg := message.PBMessage{
		Mtype:  message.CKPS_COMMIT_SEND,
		Epoch:  ep,
		Source: e.nodeID,
		Sender: e.nodeID,
		Hash:   h,
		Value:  rawCommit,
	}
	if raw, err := msg.Serialize(); err == nil {
		e.transport.Broadcast(message.MVBA, raw)
	}
	e.handleCommitSend(msg)
}

func (e *Engine) validateCommitList(ep int, raw []byte) (*commitList, bool) {
	if len(raw) == 0 || e.cbc == nil {
		return nil, false
	}
	var cl commitList
	if err := msgpack.Unmarshal(raw, &cl); err != nil {
		return nil, false
	}
	if len(cl.Entries) < e.q.QuorumSize() || len(cl.Entries) > e.n {
		return nil, false
	}

	seen := make(map[int64]bool, len(cl.Entries))
	for _, ent := range cl.Entries {
		if ent.Sender < 0 || int(ent.Sender) >= e.n || seen[ent.Sender] || len(ent.Hash) == 0 || ent.QC == nil {
			return nil, false
		}
		seen[ent.Sender] = true
		if !e.cbc.VerifyQC(ep, ent.Sender, ent.Hash, ent.QC) {
			return nil, false
		}
	}
	return &cl, true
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
	if msg.Epoch <= 0 || msg.Source < 0 || int(msg.Source) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid CKPS-MVBA MAC from node %d", msg.Source))
		return
	}

	switch msg.Mtype {
	case message.PB_VAL, message.PB_VOTE, message.PB_FINAL:
		e.cbc.HandlePBMessage(msg)
	case message.CKPS_COMMIT_SEND:
		e.handleCommitSend(msg)
	case message.CKPS_COMMIT_ECHO:
		e.handleCommitEcho(msg)
	case message.CKPS_COMMIT_READY:
		e.handleCommitReady(msg)
	case message.CKPS_VAL_REQ:
		e.handleValReq(msg)
	case message.CKPS_VAL_RESP:
		e.handleValResp(msg)
	}
}

func (e *Engine) handleCommitSend(msg message.PBMessage) {
	if msg.Source != msg.Sender || msg.Sender < 0 || int(msg.Sender) >= e.n || len(msg.Value) == 0 {
		return
	}
	h := cryptolib.GenHash(msg.Value)
	if len(msg.Hash) > 0 && !bytes.Equal(h, msg.Hash) {
		return
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est := e.getEpochLocked(msg.Epoch)
	sl := e.getCommitSlotLocked(est, msg.Sender)
	if sl.echoSent {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	cl, ok := e.validateCommitList(msg.Epoch, msg.Value)
	if !ok {
		return
	}

	hKey := string(h)
	rawCopy := make([]byte, len(msg.Value))
	copy(rawCopy, msg.Value)

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est = e.getEpochLocked(msg.Epoch)
	sl = e.getCommitSlotLocked(est, msg.Sender)
	if sl.echoSent {
		e.mu.Unlock()
		return
	}
	sl.echoSent = true
	sl.validatedRaw[hKey] = rawCopy
	sl.validatedList[hKey] = cl
	e.mu.Unlock()

	echoMsg := message.PBMessage{
		Mtype:  message.CKPS_COMMIT_ECHO,
		Epoch:  msg.Epoch,
		Source: e.nodeID,
		Sender: msg.Sender,
		Hash:   h,
		Value:  rawCopy,
	}
	if raw, err := echoMsg.Serialize(); err == nil {
		e.transport.Broadcast(message.MVBA, raw)
	}
	e.handleCommitEcho(echoMsg)
}

func (e *Engine) handleCommitEcho(msg message.PBMessage) {
	if msg.Sender < 0 || int(msg.Sender) >= e.n || len(msg.Hash) == 0 || len(msg.Value) == 0 {
		return
	}
	if !bytes.Equal(cryptolib.GenHash(msg.Value), msg.Hash) {
		return
	}
	hKey := string(msg.Hash)

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est := e.getEpochLocked(msg.Epoch)
	sl := e.getCommitSlotLocked(est, msg.Sender)
	_, alreadyValidated := sl.validatedList[hKey]
	e.mu.Unlock()

	var cl *commitList
	if !alreadyValidated {
		var ok bool
		cl, ok = e.validateCommitList(msg.Epoch, msg.Value)
		if !ok {
			return
		}
	}

	var sendReady bool
	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est = e.getEpochLocked(msg.Epoch)
	sl = e.getCommitSlotLocked(est, msg.Sender)
	if _, exists := sl.validatedList[hKey]; !exists && cl != nil {
		rawCopy := make([]byte, len(msg.Value))
		copy(rawCopy, msg.Value)
		sl.validatedRaw[hKey] = rawCopy
		sl.validatedList[hKey] = cl
	}
	if sl.echos[hKey] == nil {
		sl.echos[hKey] = make(map[int64]struct{})
	}
	sl.echos[hKey][msg.Source] = struct{}{}
	if len(sl.echos[hKey]) >= e.q.QuorumSize() && !sl.readySent {
		sl.readySent = true
		sendReady = true
	}
	e.tryDeliverCommitRBCLocked(est, sl, msg.Sender, hKey)
	e.mu.Unlock()

	if sendReady {
		e.broadcastCommitReady(msg.Epoch, msg.Sender, msg.Hash)
	}
}

func (e *Engine) broadcastCommitReady(ep int, sender int64, h []byte) {
	hCopy := make([]byte, len(h))
	copy(hCopy, h)
	readyMsg := message.PBMessage{
		Mtype:  message.CKPS_COMMIT_READY,
		Epoch:  ep,
		Source: e.nodeID,
		Sender: sender,
		Hash:   hCopy,
	}
	if raw, err := readyMsg.Serialize(); err == nil {
		e.transport.Broadcast(message.MVBA, raw)
	}
	e.handleCommitReady(readyMsg)
}

func (e *Engine) handleCommitReady(msg message.PBMessage) {
	if msg.Sender < 0 || int(msg.Sender) >= e.n || len(msg.Hash) == 0 {
		return
	}
	hKey := string(msg.Hash)

	var sendReady bool
	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est := e.getEpochLocked(msg.Epoch)
	sl := e.getCommitSlotLocked(est, msg.Sender)
	if sl.readys[hKey] == nil {
		sl.readys[hKey] = make(map[int64]struct{})
	}
	sl.readys[hKey][msg.Source] = struct{}{}
	if len(sl.readys[hKey]) >= e.q.SQuorumSize() && !sl.readySent {
		sl.readySent = true
		sendReady = true
	}
	e.tryDeliverCommitRBCLocked(est, sl, msg.Sender, hKey)
	e.mu.Unlock()

	if sendReady {
		e.broadcastCommitReady(msg.Epoch, msg.Sender, msg.Hash)
	}
}

func (e *Engine) tryDeliverCommitRBCLocked(est *ckpsEpoch, sl *rbcCommitSlot, commitSender int64, hKey string) {
	if sl.delivered {
		return
	}
	if len(sl.readys[hKey]) < e.q.QuorumSize() {
		return
	}
	cl, ok := sl.validatedList[hKey]
	if !ok || cl == nil {
		return
	}
	sl.delivered = true
	present := make(map[int64]bool, len(cl.Entries))
	for _, ent := range cl.Entries {
		present[ent.Sender] = true
		if _, exists := est.knownCerts[ent.Sender]; !exists {
			hCopy := make([]byte, len(ent.Hash))
			copy(hCopy, ent.Hash)
			est.knownCerts[ent.Sender] = &cbcCertEntry{
				Sender: ent.Sender,
				Hash:   hCopy,
				QC:     ent.QC.Clone(),
			}
		}
	}
	est.deliveredCommits[commitSender] = present
	e.cond.Broadcast()
}

func (e *Engine) lookupValue(ep int, cand int64, expectedHash []byte) ([]byte, bool) {
	if val, ok := e.cbc.GetStoredValue(ep, cand, expectedHash); ok {
		return val, true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	est, ok := e.epochs[ep]
	if !ok {
		return nil, false
	}
	val, exists := est.recoveredValues[cand]
	if !exists || (len(expectedHash) > 0 && !bytes.Equal(cryptolib.GenHash(val), expectedHash)) {
		return nil, false
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, true
}

func (e *Engine) handleValReq(msg message.PBMessage) {
	if msg.Sender < 0 || int(msg.Sender) >= e.n || len(msg.Hash) == 0 {
		return
	}
	val, ok := e.lookupValue(msg.Epoch, msg.Sender, msg.Hash)
	if !ok {
		return
	}
	resp := message.PBMessage{
		Mtype:  message.CKPS_VAL_RESP,
		Epoch:  msg.Epoch,
		Source: e.nodeID,
		Sender: msg.Sender,
		Hash:   msg.Hash,
		Value:  val,
	}
	if raw, err := resp.Serialize(); err == nil {
		e.transport.SendTo(msg.Source, message.MVBA, raw)
	}
}

func (e *Engine) handleValResp(msg message.PBMessage) {
	if msg.Sender < 0 || int(msg.Sender) >= e.n || len(msg.Value) == 0 {
		return
	}
	h := cryptolib.GenHash(msg.Value)
	if len(msg.Hash) > 0 && !bytes.Equal(h, msg.Hash) {
		return
	}
	if e.validateFn != nil && !e.validateFn(msg.Epoch, msg.Value) {
		return
	}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est := e.getEpochLocked(msg.Epoch)
	if cert, ok := est.knownCerts[msg.Sender]; ok && !bytes.Equal(cert.Hash, h) {
		e.mu.Unlock()
		return
	}
	if _, exists := est.recoveredValues[msg.Sender]; !exists {
		cp := make([]byte, len(msg.Value))
		copy(cp, msg.Value)
		est.recoveredValues[msg.Sender] = cp
		e.cond.Broadcast()
	}
	e.mu.Unlock()
}

func derivePermutation(seed []byte, n int) []int {
	perm := make([]int, n)
	for i := 0; i < n; i++ {
		perm[i] = i
	}
	var buf [40]byte
	copy(buf[:32], seed)
	for i := n - 1; i > 0; i-- {
		binary.BigEndian.PutUint64(buf[32:40], uint64(i))
		sum := sha256.Sum256(buf[:])
		j := int(binary.BigEndian.Uint64(sum[:8]) % uint64(i+1))
		perm[i], perm[j] = perm[j], perm[i]
	}
	return perm
}

// ProposeAndWait executes CKPS01 MVBA for epoch ep on input proposal and blocks until agreement.
func (e *Engine) ProposeAndWait(ctx context.Context, ep int, proposal []byte) ([]byte, error) {
	tStart := utils.MakeTimestamp()
	e.mu.Lock()
	if e.minActiveEpoch == 0 || ep >= e.minActiveEpoch {
		est := e.getEpochLocked(ep)
		if est.startMs == 0 {
			est.startMs = tStart
		}
	}
	e.mu.Unlock()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			e.mu.Lock()
			e.cond.Broadcast()
			e.mu.Unlock()
		case <-done:
		}
	}()
	defer close(done)

	// Launch own CBC asynchronously so slow peers never block entering Commit phase if 2f+1 other CBCs finish first.
	go func() {
		valHash, qc, err := e.cbc.Propose(ctx, ep, proposal, nil)
		if err == nil && qc != nil {
			e.cbc.MulticastFinal(ep, true, proposal, valHash, qc)
		}
	}()

	// Wait for 2f+1 Commit-list RBCs to deliver.
	e.mu.Lock()
	for {
		if ctx.Err() != nil {
			e.mu.Unlock()
			return nil, ctx.Err()
		}
		est := e.getEpochLocked(ep)
		if len(est.deliveredCommits) >= e.q.QuorumSize() {
			if est.commitDoneMs == 0 {
				est.commitDoneMs = utils.MakeTimestamp()
			}
			break
		}
		e.cond.Wait()
	}
	e.mu.Unlock()

	// Reveal common permutation pi via (f+1) threshold coin.
	coinBytes, err := e.coin.WaitCoinBytes(ctx, ep, coin.ElectionRound)
	if err != nil {
		return nil, err
	}
	perm := derivePermutation(coinBytes, e.n)

	for idx := 0; idx < e.n; idx++ {
		cand := int64(perm[idx])

		// CKPS01 voting condition:
		//   vote 1 if knownCerts[cand] != nil;
		//   vote 0 if >= 2f+1 delivered CommitLists omit cand.
		var vote int
		e.mu.Lock()
		for {
			if ctx.Err() != nil {
				e.mu.Unlock()
				return nil, ctx.Err()
			}
			est := e.getEpochLocked(ep)
			if est.knownCerts[cand] != nil {
				vote = 1
				break
			}
			omitCount := 0
			for _, present := range est.deliveredCommits {
				if !present[cand] {
					omitCount++
				}
			}
			if omitCount >= e.q.QuorumSize() {
				vote = 0
				break
			}
			e.cond.Wait()
		}
		e.mu.Unlock()

		abaBit, err := e.aba.ProposeAndWait(ctx, ep*e.n+idx, vote)
		if err != nil {
			return nil, err
		}
		if abaBit == 0 {
			continue
		}

		// Decided cand! Obtain targetHash from knownCerts[cand] (guaranteed by Commit-RBC totality).
		var targetHash []byte
		e.mu.Lock()
		for {
			if ctx.Err() != nil {
				e.mu.Unlock()
				return nil, ctx.Err()
			}
			est := e.getEpochLocked(ep)
			if cert := est.knownCerts[cand]; cert != nil {
				targetHash = make([]byte, len(cert.Hash))
				copy(targetHash, cert.Hash)
				break
			}
			e.cond.Wait()
		}
		e.mu.Unlock()

		val, ok := e.lookupValue(ep, cand, targetHash)
		if !ok {
			req := message.PBMessage{
				Mtype:  message.CKPS_VAL_REQ,
				Epoch:  ep,
				Source: e.nodeID,
				Sender: cand,
				Hash:   targetHash,
			}
			if raw, err := req.Serialize(); err == nil {
				e.transport.Broadcast(message.MVBA, raw)
			}
			e.mu.Lock()
			for {
				if ctx.Err() != nil {
					e.mu.Unlock()
					return nil, ctx.Err()
				}
				est := e.getEpochLocked(ep)
				if rec, exists := est.recoveredValues[cand]; exists && bytes.Equal(cryptolib.GenHash(rec), targetHash) {
					val = make([]byte, len(rec))
					copy(val, rec)
					break
				}
				e.cond.Wait()
			}
			e.mu.Unlock()
		}

		// Broadcast value once to ensure any peer lacking the preimage also finishes immediately.
		var shouldBroadcast bool
		e.mu.Lock()
		est := e.getEpochLocked(ep)
		if !est.respBroadcasted[cand] {
			est.respBroadcasted[cand] = true
			shouldBroadcast = true
		}
		e.mu.Unlock()
		if shouldBroadcast {
			resp := message.PBMessage{
				Mtype:  message.CKPS_VAL_RESP,
				Epoch:  ep,
				Source: e.nodeID,
				Sender: cand,
				Hash:   targetHash,
				Value:  val,
			}
			if raw, err := resp.Serialize(); err == nil {
				e.transport.Broadcast(message.MVBA, raw)
			}
		}
		return val, nil
	}

	return nil, fmt.Errorf("CKPS01 exhausted all %d permutation candidates without deciding 1", e.n)
}

// GetEpochTimings returns (cbcCommitRBCMs, commitDoneMs, ok) for Dumbo BreakdownLog calculation.
func (e *Engine) GetEpochTimings(ep int) (int64, int64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	est, ok := e.epochs[ep]
	if !ok || est.startMs == 0 {
		return 0, 0, false
	}
	dur := est.commitDoneMs - est.startMs
	if dur < 0 {
		dur = 0
	}
	return dur, est.commitDoneMs, true
}

func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 {
		return
	}
	e.cbc.ClearEpoch(oldEpoch)
	e.aba.ClearInstancesBefore((oldEpoch + 1) * e.n)
	e.coin.ClearEpoch(oldEpoch)

	e.mu.Lock()
	defer e.mu.Unlock()
	if oldEpoch+1 > e.minActiveEpoch {
		e.minActiveEpoch = oldEpoch + 1
	}
	for ep := range e.epochs {
		if ep <= oldEpoch {
			delete(e.epochs, ep)
		}
	}
	e.cond.Broadcast()
}
