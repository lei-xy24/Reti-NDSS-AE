package retimvba

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/pisa"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sync"

	"github.com/vmihailenco/msgpack"
)

const (
	vanillaSigDomain     = "RETI-MVBA-VANILLA-APID-V1:"
	MinABAStride         = 256
	maxBufferedPerSender = 16
)

// PredicateFunc checks external validity Q(v) of an MVBA proposal.
type PredicateFunc func(value []byte) bool

// WireMessage carries Vanilla APID (Fig. 4), Bracha RA (Fig. 10), and Reti-MVBA (Fig. 7) messages.
type WireMessage struct {
	Mtype  message.TypeOfMessage
	Epoch  int
	Iter   int
	Source int64
	Dealer int64
	HasVal bool
	Value  []byte
	Hash   []byte
	Sig    []byte
	Hash2  []byte
	Sig2   []byte
}

func (m *WireMessage) Serialize() ([]byte, error) {
	return msgpack.Marshal(m)
}

func DeserializeWireMessage(raw []byte) (WireMessage, error) {
	var m WireMessage
	err := msgpack.Unmarshal(raw, &m)
	return m, err
}

type signedPair struct {
	val  []byte
	hash []byte
	sig  []byte
}

type outbound struct {
	unicast bool
	dest    int64
	proto   message.ProtocolType
	msg     WireMessage
}

type iterState struct {
	started    bool
	leader     int64
	abaID      int
	abaStarted bool
	abaPropBit int
	raStarted  bool
	raReadyOut bool
	raDecided  bool
	raOutput   []byte
	raDone     chan struct{}
	exitSent   bool

	fwdSeen     map[int64]bool
	botSenders  map[int64]struct{}
	equiv       map[string]signedPair // string(hash) -> signedPair (capped at 2)
	echoSenders map[string]map[int64]struct{}
	echoValues  map[string][]byte
	rdySenders  map[string]map[int64]struct{}
	rdyValues   map[string][]byte

	pendingBySender map[int64][]WireMessage
}

func newIterState(abaID int) *iterState {
	return &iterState{
		leader:          -1,
		abaID:           abaID,
		abaPropBit:      -1,
		raDone:          make(chan struct{}),
		fwdSeen:         make(map[int64]bool),
		botSenders:      make(map[int64]struct{}),
		equiv:           make(map[string]signedPair, 2),
		echoSenders:     make(map[string]map[int64]struct{}),
		echoValues:      make(map[string][]byte),
		rdySenders:      make(map[string]map[int64]struct{}),
		rdyValues:       make(map[string][]byte),
		pendingBySender: make(map[int64][]WireMessage),
	}
}

type epochState struct {
	proposed    bool
	iterStarted bool
	predicate   PredicateFunc

	dispersed  map[int64]*signedPair          // dealer -> first valid (v, hash(v), sig)
	dealerEqv  map[int64]map[string]signedPair // dealer -> hash -> signedPair (capped at 2)
	repSenders map[int64]struct{}             // distinct peers acknowledging our own APID_self
	repReady   chan struct{}
	repClosed  bool

	iters      map[int]*iterState
	decided    bool
	decidedVal []byte
	done       chan struct{}
}

func newEpochState() *epochState {
	return &epochState{
		dispersed:  make(map[int64]*signedPair),
		dealerEqv:  make(map[int64]map[string]signedPair),
		repSenders: make(map[int64]struct{}),
		repReady:   make(chan struct{}),
		iters:      make(map[int]*iterState),
		done:       make(chan struct{}),
	}
}

// Engine implements Reti-MVBA (Paper Section VI, Fig. 7) over Vanilla APID (Fig. 4),
// Bracha Reliable Agreement (Fig. 10), Pillar unbiased ABA, and high-threshold common coin.
type Engine struct {
	ctx       context.Context
	nodeID    int64
	n         int
	abaStride int
	q         quorum.Params
	crypto    *cryptolib.Crypto
	transport communication.Transport
	highCoin  *coin.Engine
	aba       *pisa.Engine
	log       *logging.Logger
	verbose   bool

	mu             sync.Mutex
	minActiveEpoch int
	epochs         map[int]*epochState
}

func NewEngine(
	ctx context.Context,
	nodeID int64,
	n int,
	q quorum.Params,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	highCoin *coin.Engine,
	pillarABA *pisa.Engine,
	log *logging.Logger,
	verbose bool,
) *Engine {
	if ctx == nil {
		ctx = context.Background()
	}
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	stride := n
	if stride < MinABAStride {
		stride = MinABAStride
	}
	if pillarABA != nil {
		pillarABA.SetBiasRoundZero(false)
		pillarABA.SetInstanceStride(stride)
	}
	return &Engine{
		ctx:       ctx,
		nodeID:    nodeID,
		n:         n,
		abaStride: stride,
		q:         q,
		crypto:    crypto,
		transport: transport,
		highCoin:  highCoin,
		aba:       pillarABA,
		log:       log,
		verbose:   verbose,
		epochs:    make(map[int]*epochState),
	}
}

func formatSigPayload(ep int, dealer int64, valHash []byte) []byte {
	buf := make([]byte, len(vanillaSigDomain)+16+len(valHash))
	off := copy(buf, vanillaSigDomain)
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(ep))
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], uint64(dealer))
	off += 8
	copy(buf[off:], valHash)
	return buf
}

func (e *Engine) signDispersal(ep int, valHash []byte) []byte {
	if e.crypto == nil || e.crypto.ECDSA() == nil {
		return nil
	}
	return e.crypto.ECDSA().Sign(formatSigPayload(ep, e.nodeID, valHash))
}

func (e *Engine) verifyDispersalSig(ep int, dealer int64, valHash []byte, sig []byte) bool {
	if e.crypto == nil || e.crypto.ECDSA() == nil || len(valHash) != sha256.Size || len(sig) == 0 {
		return false
	}
	if dealer < 0 || int(dealer) >= e.n {
		return false
	}
	return e.crypto.ECDSA().Verify(dealer, formatSigPayload(ep, dealer, valHash), sig)
}

func (e *Engine) getOrCreateEpochLocked(ep int) *epochState {
	st, ok := e.epochs[ep]
	if !ok {
		st = newEpochState()
		e.epochs[ep] = st
	}
	return st
}

func (e *Engine) getOrCreateIterLocked(ep int, st *epochState, iter int) *iterState {
	it, ok := st.iters[iter]
	if !ok {
		it = newIterState(ep*e.abaStride + iter)
		st.iters[iter] = it
	}
	return it
}

func (e *Engine) dispatch(out []outbound, abaProposals []struct{ id, bit int }) {
	for i := range out {
		raw, err := out[i].msg.Serialize()
		if err != nil {
			continue
		}
		if out[i].unicast {
			e.transport.SendTo(out[i].dest, out[i].proto, raw)
		} else {
			e.transport.Broadcast(out[i].proto, raw)
		}
	}
	for _, ap := range abaProposals {
		e.aba.StartFromRoundZero(ap.id, ap.bit)
	}
}

func (e *Engine) addDealerEquivLocked(st *epochState, dealer int64, sp signedPair) {
	m, ok := st.dealerEqv[dealer]
	if !ok {
		m = make(map[string]signedPair, 2)
		st.dealerEqv[dealer] = m
	}
	hk := string(sp.hash)
	if _, exists := m[hk]; !exists && len(m) < 2 {
		m[hk] = signedPair{
			val:  utils.CopyBytes(sp.val),
			hash: utils.CopyBytes(sp.hash),
			sig:  utils.CopyBytes(sp.sig),
		}
	}
}

// ProposeAndWait executes one Reti-MVBA instance for epoch ep with input proposal and predicate Q.
func (e *Engine) ProposeAndWait(
	ctx context.Context,
	ep int,
	proposal []byte,
	predicate PredicateFunc,
) ([]byte, error) {
	if ep <= 0 || len(proposal) == 0 {
		return nil, fmt.Errorf("invalid Reti-MVBA input (ep=%d, len=%d)", ep, len(proposal))
	}
	if predicate != nil && !predicate(proposal) {
		return nil, fmt.Errorf("local Reti-MVBA proposal failed predicate Q at epoch %d", ep)
	}

	valCopy := utils.CopyBytes(proposal)
	valHash := cryptolib.GenHash(valCopy)
	sig := e.signDispersal(ep, valHash)
	if len(sig) == 0 {
		return nil, fmt.Errorf("Reti-MVBA ECDSA signing failed at epoch %d", ep)
	}

	var out []outbound
	var launchIter bool

	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, fmt.Errorf("stale Reti-MVBA epoch %d", ep)
	}
	st := e.getOrCreateEpochLocked(ep)
	if !st.proposed {
		st.proposed = true
		st.predicate = predicate
		out = append(out, outbound{
			proto: message.MVBA,
			msg: WireMessage{
				Mtype:  message.RETI_MVBA_SEND,
				Epoch:  ep,
				Source: e.nodeID,
				Dealer: e.nodeID,
				HasVal: true,
				Value:  valCopy,
				Hash:   valHash,
				Sig:    sig,
			},
		})
		if len(st.repSenders) >= e.q.QuorumSize() && !st.repClosed {
			st.repClosed = true
			close(st.repReady)
		}
		if !st.iterStarted {
			st.iterStarted = true
			launchIter = true
		}
	}
	done := st.done
	e.mu.Unlock()

	e.dispatch(out, nil)
	if launchIter {
		go e.runEpoch(ep, st)
	}

	select {
	case <-done:
		e.mu.Lock()
		res := utils.CopyBytes(st.decidedVal)
		e.mu.Unlock()
		return res, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-e.ctx.Done():
		return nil, e.ctx.Err()
	}
}

func (e *Engine) runEpoch(ep int, st *epochState) {
	// Figure 7 dissemination phase: wait for n - f (REP, self) acknowledgments before entering iteration phase.
	select {
	case <-st.repReady:
	case <-st.done:
		return
	case <-e.ctx.Done():
		return
	}

	for iter := 0; iter < e.abaStride; iter++ {
		e.mu.Lock()
		stopped := st.decided || (e.minActiveEpoch > 0 && ep < e.minActiveEpoch)
		pred := st.predicate
		e.mu.Unlock()
		if stopped {
			return
		}

		// High-threshold (2f+1) common coin leader election: k <- Election(ep, iter).
		leaderInt, err := e.highCoin.WaitLeader(e.ctx, ep, coin.ElectionRoundForIter(iter))
		if err != nil {
			return
		}
		leader := int64(leaderInt)

		// Trigger p-recover for APID_{ep, iter, leader}.
		var out []outbound
		var abaProps []struct{ id, bit int }

		e.mu.Lock()
		if st.decided || (e.minActiveEpoch > 0 && ep < e.minActiveEpoch) {
			e.mu.Unlock()
			return
		}
		it := e.getOrCreateIterLocked(ep, st, iter)
		e.startRecoveryLocked(ep, st, iter, it, leader, &out, &abaProps)
		abaID := it.abaID
		raDone := it.raDone
		e.mu.Unlock()

		e.dispatch(out, abaProps)

		// Wait for Pillar ABA_{ep, iter} decision b in {0, 1}.
		b, err := e.aba.WaitDecide(e.ctx, abaID)
		if err != nil {
			return
		}
		if b == 1 {
			// Figure 4 line 50: If b = 1, wait until O != \bot, p-deliver v.
			select {
			case <-raDone:
			case <-st.done:
				return
			case <-e.ctx.Done():
				return
			}
			e.mu.Lock()
			v := utils.CopyBytes(it.raOutput)
			e.mu.Unlock()

			// Figure 7 line 364: If v_k != \bot and Q(v_k) holds, mvba-decide v_k.
			if len(v) > 0 && (pred == nil || pred(v)) {
				e.mu.Lock()
				if !st.decided {
					st.decided = true
					st.decidedVal = v
					close(st.done)
				}
				e.mu.Unlock()
				return
			}
		}
	}
}

func (e *Engine) startRecoveryLocked(
	ep int,
	st *epochState,
	iter int,
	it *iterState,
	leader int64,
	out *[]outbound,
	abaProps *[]struct{ id, bit int },
) {
	if it.started {
		return
	}
	it.started = true
	it.leader = leader

	// Seed equivocation set E with any already-observed valid signatures from leader.
	if eqMap, ok := st.dealerEqv[leader]; ok {
		for hk, sp := range eqMap {
			if len(it.equiv) < 2 {
				it.equiv[hk] = sp
			}
		}
	}

	if disp, ok := st.dispersed[leader]; ok && disp != nil {
		*out = append(*out, outbound{
			proto: message.MVBA,
			msg: WireMessage{
				Mtype:  message.RETI_MVBA_FWD,
				Epoch:  ep,
				Iter:   iter,
				Source: e.nodeID,
				Dealer: leader,
				HasVal: true,
				Value:  utils.CopyBytes(disp.val),
				Hash:   utils.CopyBytes(disp.hash),
				Sig:    utils.CopyBytes(disp.sig),
			},
		})
		e.collectLocked(ep, st, iter, it, disp.val, disp.hash, disp.sig, out, abaProps)
	} else {
		*out = append(*out, outbound{
			proto: message.MVBA,
			msg: WireMessage{
				Mtype:  message.RETI_MVBA_FWD,
				Epoch:  ep,
				Iter:   iter,
				Source: e.nodeID,
				Dealer: leader,
				HasVal: false,
			},
		})
	}

	if len(it.equiv) >= 2 {
		e.exitLocked(ep, iter, it, out, abaProps)
	}

	// Replay any peer recovery messages that arrived before local leader election completed.
	for _, queue := range it.pendingBySender {
		for _, m := range queue {
			e.applyIterMsgLocked(ep, st, iter, it, m, out, abaProps)
		}
	}
	it.pendingBySender = nil
}

func (e *Engine) proposeABALocked(it *iterState, bit int, abaProps *[]struct{ id, bit int }) {
	if it.abaStarted {
		return
	}
	it.abaStarted = true
	it.abaPropBit = bit
	*abaProps = append(*abaProps, struct{ id, bit int }{id: it.abaID, bit: bit})
}

func (e *Engine) exitLocked(
	ep int,
	iter int,
	it *iterState,
	out *[]outbound,
	abaProps *[]struct{ id, bit int },
) {
	e.proposeABALocked(it, 0, abaProps)
	if len(it.equiv) >= 2 && !it.exitSent {
		it.exitSent = true
		pairs := make([]signedPair, 0, 2)
		for _, sp := range it.equiv {
			pairs = append(pairs, sp)
			if len(pairs) == 2 {
				break
			}
		}
		if len(pairs) == 2 {
			*out = append(*out, outbound{
				proto: message.MVBA,
				msg: WireMessage{
					Mtype:  message.RETI_MVBA_EXIT,
					Epoch:  ep,
					Iter:   iter,
					Source: e.nodeID,
					Dealer: it.leader,
					Hash:   utils.CopyBytes(pairs[0].hash),
					Sig:    utils.CopyBytes(pairs[0].sig),
					Hash2:  utils.CopyBytes(pairs[1].hash),
					Sig2:   utils.CopyBytes(pairs[1].sig),
				},
			})
		}
	}
}

func (e *Engine) collectLocked(
	ep int,
	st *epochState,
	iter int,
	it *iterState,
	val []byte,
	valHash []byte,
	sig []byte,
	out *[]outbound,
	abaProps *[]struct{ id, bit int },
) {
	// Figure 4 Collect(v, \sigma): If RA_s has not been started, r-propose v (Figure 10 Bracha RA).
	if !it.raStarted {
		it.raStarted = true
		*out = append(*out, outbound{
			proto: message.MVBA,
			msg: WireMessage{
				Mtype:  message.RETI_MVBA_RA_ECHO,
				Epoch:  ep,
				Iter:   iter,
				Source: e.nodeID,
				Dealer: it.leader,
				Value:  utils.CopyBytes(val),
				Hash:   utils.CopyBytes(valHash),
			},
		})
	}
	sp := signedPair{
		val:  utils.CopyBytes(val),
		hash: utils.CopyBytes(valHash),
		sig:  utils.CopyBytes(sig),
	}
	e.addDealerEquivLocked(st, it.leader, sp)
	hk := string(valHash)
	if _, exists := it.equiv[hk]; !exists && len(it.equiv) < 2 {
		it.equiv[hk] = sp
	}
	if len(it.equiv) >= 2 {
		e.exitLocked(ep, iter, it, out, abaProps)
	}
}

func (e *Engine) applyIterMsgLocked(
	ep int,
	st *epochState,
	iter int,
	it *iterState,
	m WireMessage,
	out *[]outbound,
	abaProps *[]struct{ id, bit int },
) {
	switch m.Mtype {
	case message.RETI_MVBA_FWD:
		if m.Dealer != it.leader || it.fwdSeen[m.Source] {
			return
		}
		if !m.HasVal {
			it.fwdSeen[m.Source] = true
			it.botSenders[m.Source] = struct{}{}
			if len(it.botSenders) >= e.q.QuorumSize() {
				e.exitLocked(ep, iter, it, out, abaProps)
			}
			return
		}
		if len(m.Value) == 0 {
			return
		}
		vh := cryptolib.GenHash(m.Value)
		if len(m.Hash) > 0 && !bytes.Equal(vh, m.Hash) {
			return
		}
		if !e.verifyDispersalSig(ep, it.leader, vh, m.Sig) {
			return
		}
		it.fwdSeen[m.Source] = true
		e.collectLocked(ep, st, iter, it, m.Value, vh, m.Sig, out, abaProps)

	case message.RETI_MVBA_EXIT:
		if m.Dealer != it.leader || len(m.Hash) != sha256.Size || len(m.Hash2) != sha256.Size {
			return
		}
		if bytes.Equal(m.Hash, m.Hash2) {
			return
		}
		if !e.verifyDispersalSig(ep, it.leader, m.Hash, m.Sig) || !e.verifyDispersalSig(ep, it.leader, m.Hash2, m.Sig2) {
			return
		}
		// Populate E with both conflicting signatures so this replica also amplifies EXIT once (Lemma D.2).
		sp1 := signedPair{hash: utils.CopyBytes(m.Hash), sig: utils.CopyBytes(m.Sig)}
		sp2 := signedPair{hash: utils.CopyBytes(m.Hash2), sig: utils.CopyBytes(m.Sig2)}
		e.addDealerEquivLocked(st, it.leader, sp1)
		e.addDealerEquivLocked(st, it.leader, sp2)
		if _, ok := it.equiv[string(m.Hash)]; !ok && len(it.equiv) < 2 {
			it.equiv[string(m.Hash)] = sp1
		}
		if _, ok := it.equiv[string(m.Hash2)]; !ok && len(it.equiv) < 2 {
			it.equiv[string(m.Hash2)] = sp2
		}
		e.exitLocked(ep, iter, it, out, abaProps)

	case message.RETI_MVBA_RA_ECHO:
		if len(m.Value) == 0 {
			return
		}
		vh := cryptolib.GenHash(m.Value)
		hk := string(vh)
		senders, ok := it.echoSenders[hk]
		if !ok {
			senders = make(map[int64]struct{})
			it.echoSenders[hk] = senders
			it.echoValues[hk] = utils.CopyBytes(m.Value)
		}
		senders[m.Source] = struct{}{}
		if len(senders) >= e.q.QuorumSize() && !it.raReadyOut {
			it.raReadyOut = true
			*out = append(*out, outbound{
				proto: message.MVBA,
				msg: WireMessage{
					Mtype:  message.RETI_MVBA_RA_READY,
					Epoch:  ep,
					Iter:   iter,
					Source: e.nodeID,
					Dealer: it.leader,
					Value:  utils.CopyBytes(it.echoValues[hk]),
					Hash:   vh,
				},
			})
		}

	case message.RETI_MVBA_RA_READY:
		if len(m.Value) == 0 {
			return
		}
		vh := cryptolib.GenHash(m.Value)
		hk := string(vh)
		senders, ok := it.rdySenders[hk]
		if !ok {
			senders = make(map[int64]struct{})
			it.rdySenders[hk] = senders
			it.rdyValues[hk] = utils.CopyBytes(m.Value)
		}
		senders[m.Source] = struct{}{}
		if len(senders) >= e.q.SQuorumSize() && !it.raReadyOut {
			it.raReadyOut = true
			*out = append(*out, outbound{
				proto: message.MVBA,
				msg: WireMessage{
					Mtype:  message.RETI_MVBA_RA_READY,
					Epoch:  ep,
					Iter:   iter,
					Source: e.nodeID,
					Dealer: it.leader,
					Value:  utils.CopyBytes(it.rdyValues[hk]),
					Hash:   vh,
				},
			})
		}
		if len(senders) >= e.q.QuorumSize() && !it.raDecided {
			it.raDecided = true
			it.raOutput = utils.CopyBytes(it.rdyValues[hk])
			close(it.raDone)
			// Figure 4 line 43: Upon v != \bot is r-decided in RA_s, O <- v; if ABA_s not started, aba-propose 1.
			e.proposeABALocked(it, 1, abaProps)
		}
	}
}

// HandleMsg processes inbound MAC-authenticated Reti-MVBA wire messages.
func (e *Engine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	m, err := DeserializeWireMessage(env.Msg)
	if err != nil {
		return
	}
	if m.Epoch <= 0 || m.Source < 0 || int(m.Source) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, m.Source, env) {
		e.log.Print(e.verbose, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid Reti-MVBA MAC from node %d", m.Source))
		return
	}

	// Pre-verify dispersal signature outside the mutex on SEND messages.
	var sendHash []byte
	if m.Mtype == message.RETI_MVBA_SEND {
		if m.Dealer != m.Source || len(m.Value) == 0 {
			return
		}
		sendHash = cryptolib.GenHash(m.Value)
		if len(m.Hash) > 0 && !bytes.Equal(sendHash, m.Hash) {
			return
		}
		if !e.verifyDispersalSig(m.Epoch, m.Dealer, sendHash, m.Sig) {
			return
		}
	}

	var out []outbound
	var abaProps []struct{ id, bit int }

	e.mu.Lock()
	if e.minActiveEpoch > 0 && m.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st := e.getOrCreateEpochLocked(m.Epoch)

	switch m.Mtype {
	case message.RETI_MVBA_SEND:
		sp := signedPair{
			val:  utils.CopyBytes(m.Value),
			hash: sendHash,
			sig:  utils.CopyBytes(m.Sig),
		}
		e.addDealerEquivLocked(st, m.Dealer, sp)
		if _, exists := st.dispersed[m.Dealer]; !exists {
			st.dispersed[m.Dealer] = &sp
			// Figure 7 line 355: Upon completing the dispersal phase of APID_j, send (REP, j) to p_j.
			out = append(out, outbound{
				unicast: true,
				dest:    m.Dealer,
				proto:   message.MVBA,
				msg: WireMessage{
					Mtype:  message.RETI_MVBA_REP,
					Epoch:  m.Epoch,
					Source: e.nodeID,
					Dealer: m.Dealer,
				},
			})
		}

	case message.RETI_MVBA_REP:
		if m.Dealer != e.nodeID {
			e.mu.Unlock()
			return
		}
		st.repSenders[m.Source] = struct{}{}
		if st.proposed && len(st.repSenders) >= e.q.QuorumSize() && !st.repClosed {
			st.repClosed = true
			close(st.repReady)
		}

	case message.RETI_MVBA_FWD, message.RETI_MVBA_EXIT, message.RETI_MVBA_RA_ECHO, message.RETI_MVBA_RA_READY:
		if m.Iter < 0 || m.Iter >= e.abaStride {
			e.mu.Unlock()
			return
		}
		it := e.getOrCreateIterLocked(m.Epoch, st, m.Iter)
		if !it.started {
			if len(it.pendingBySender[m.Source]) < maxBufferedPerSender {
				it.pendingBySender[m.Source] = append(it.pendingBySender[m.Source], m)
			}
			e.mu.Unlock()
			return
		}
		e.applyIterMsgLocked(m.Epoch, st, m.Iter, it, m, &out, &abaProps)
	}
	e.mu.Unlock()

	e.dispatch(out, abaProps)
}

// ClearEpoch prunes Reti-MVBA, Pillar ABA, and high-threshold coin state for epochs <= oldEpoch.
func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 {
		return
	}
	e.mu.Lock()
	if oldEpoch+1 > e.minActiveEpoch {
		e.minActiveEpoch = oldEpoch + 1
	}
	for ep := range e.epochs {
		if ep <= oldEpoch {
			delete(e.epochs, ep)
		}
	}
	e.mu.Unlock()

	if e.aba != nil {
		e.aba.ClearEpoch(oldEpoch)
	}
	if e.highCoin != nil {
		e.highCoin.ClearEpoch(oldEpoch)
	}
}
