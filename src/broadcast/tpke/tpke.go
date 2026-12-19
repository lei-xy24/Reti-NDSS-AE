package tpke

import (
	"context"
	"fmt"
	"runtime"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/cryptolib/bls"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/quorum"
	"sync"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

type cipherSlot struct {
	registered     bool
	invalidCT      bool
	parsed         *bls.ParsedTPKECiphertext
	seenSenders    map[int64]bool
	rawShares      map[int64][]byte // shares buffered before registration or while threshold verifications are in flight
	verified       map[int64]bls12381.G2Affine
	verifyingCount int
	combining      bool
	decDone        bool
	plaintext      []byte
}

type epochState struct {
	slots        map[int]*cipherSlot // proposer index j in [0..n-1] -> cipherSlot
	targetSet    map[int]bool
	pendingCount int
	allDone      bool
	doneCh       chan struct{}
}

// Engine implements the post-ACS threshold decryption round of HoneyBadgerBFT / Dumbo (§8.1) / sDumbo (Appendix A):
//  1. For each j in S: compute e_{j,i} := TPKE.DecShare(SK_i, C_j) and multicast DEC(ep, j, i, e_{j,i}).
//  2. Verify incoming DEC(ep, j, k, e_{j,k}) shares individually via Baek-Zheng pairing check until f + 1 valid shares are collected.
//  3. Combine f + 1 valid shares via Lagrange interpolation in G2 and output y_j := TPKE.Dec(...).
//
// Early DEC shares arriving from faster peers before local ACS finishes are buffered and verified upon registration.
type Engine struct {
	nodeID    int64
	n         int
	q         quorum.Params
	proto     message.ProtocolType
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	mu             sync.Mutex
	epochs         map[int]*epochState
	minActiveEpoch int
}

func NewEngine(
	nodeID int64,
	n int,
	proto message.ProtocolType,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	log *logging.Logger,
) *Engine {
	if log == nil {
		log = logging.NewDiscardLogger()
	}
	return &Engine{
		nodeID:    nodeID,
		n:         n,
		q:         quorum.NewParams(n),
		proto:     proto,
		crypto:    crypto,
		transport: transport,
		log:       log,
		epochs:    make(map[int]*epochState),
	}
}

func (e *Engine) getEpochLocked(ep int) *epochState {
	st, ok := e.epochs[ep]
	if !ok {
		st = &epochState{
			slots:  make(map[int]*cipherSlot, e.n),
			doneCh: make(chan struct{}),
		}
		e.epochs[ep] = st
	}
	return st
}

func (e *Engine) getSlotLocked(est *epochState, idx int) *cipherSlot {
	sl, ok := est.slots[idx]
	if !ok {
		sl = &cipherSlot{
			seenSenders: make(map[int64]bool),
			rawShares:   make(map[int64][]byte),
			verified:    make(map[int64]bls12381.G2Affine),
		}
		est.slots[idx] = sl
	}
	return sl
}

func (e *Engine) markSlotFinishedLocked(est *epochState, idx int, sl *cipherSlot, plain []byte) {
	if sl.decDone {
		return
	}
	sl.decDone = true
	sl.plaintext = plain
	sl.rawShares = nil
	sl.verified = nil
	if est.targetSet != nil && est.targetSet[idx] && est.pendingCount > 0 {
		est.pendingCount--
		if est.pendingCount == 0 && !est.allDone {
			est.allDone = true
			close(est.doneCh)
		}
	}
}

// ClearEpoch prunes completed threshold decryption states up to and including oldEpoch.
func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 {
		return
	}
	e.mu.Lock()
	if oldEpoch+1 > e.minActiveEpoch {
		e.minActiveEpoch = oldEpoch + 1
	}
	for ep := range e.epochs {
		if ep < e.minActiveEpoch {
			delete(e.epochs, ep)
		}
	}
	e.mu.Unlock()
}

// DecryptSelected executes Step 3 ("Decryption") of Dumbo §8.1 / sDumbo Appendix A for the ACS-agreed
// ciphertext map selectedCiphertexts (proposerIdx j -> C_j), returning decrypted plaintexts by proposerIdx j.
// Invalid/malformed Byzantine ciphertexts deterministically yield nil entries across all honest replicas.
func (e *Engine) DecryptSelected(ctx context.Context, ep int, selectedCiphertexts map[int][]byte) (map[int][]byte, error) {
	if len(selectedCiphertexts) == 0 {
		return map[int][]byte{}, nil
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return nil, fmt.Errorf("TPKE BLS keystore not initialized")
	}
	threshold := blsKS.TPKEThreshold()
	if threshold <= 0 {
		threshold = e.q.SQuorumSize()
	}

	type regItem struct {
		idx     int
		valid   bool
		parsed  *bls.ParsedTPKECiphertext
		myShare []byte
	}

	indices := make([]int, 0, len(selectedCiphertexts))
	for idx := range selectedCiphertexts {
		if idx >= 0 && idx < e.n {
			indices = append(indices, idx)
		}
	}

	items := make([]regItem, len(indices))
	workers := runtime.NumCPU()
	if workers > len(indices) {
		workers = len(indices)
	}
	if workers <= 1 {
		for k, idx := range indices {
			sh, parsed, ok := blsKS.TPKEDecShare(selectedCiphertexts[idx])
			items[k] = regItem{idx: idx, valid: ok, parsed: parsed, myShare: sh}
		}
	} else {
		var wg sync.WaitGroup
		jobCh := make(chan int, len(indices))
		for k := range indices {
			jobCh <- k
		}
		close(jobCh)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := range jobCh {
					idx := indices[k]
					sh, parsed, ok := blsKS.TPKEDecShare(selectedCiphertexts[idx])
					items[k] = regItem{idx: idx, valid: ok, parsed: parsed, myShare: sh}
				}
			}()
		}
		wg.Wait()
	}

	// Register ciphertexts and collect up to `threshold` initial shares (own share + early peer shares) per slot.
	type verifyJob struct {
		idx    int
		source int64
		share  []byte
		parsed *bls.ParsedTPKECiphertext
	}
	var initialJobs []verifyJob

	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, fmt.Errorf("TPKE epoch %d already pruned", ep)
	}
	est := e.getEpochLocked(ep)
	est.targetSet = make(map[int]bool, len(items))
	est.pendingCount = 0

	for k := range items {
		it := &items[k]
		est.targetSet[it.idx] = true
		sl := e.getSlotLocked(est, it.idx)
		sl.registered = true
		if !it.valid {
			sl.invalidCT = true
			sl.decDone = true
			sl.plaintext = nil
			sl.rawShares = nil
			sl.verified = nil
			continue
		}
		sl.parsed = it.parsed
		est.pendingCount++

		if len(it.myShare) == bls.TPKEShareSize && !sl.seenSenders[e.nodeID] {
			sl.seenSenders[e.nodeID] = true
			cp := make([]byte, bls.TPKEShareSize)
			copy(cp, it.myShare)
			sl.rawShares[e.nodeID] = cp
		}
		for len(sl.verified)+sl.verifyingCount < threshold && len(sl.rawShares) > 0 {
			var pickSrc int64
			var pickShare []byte
			for src, raw := range sl.rawShares {
				pickSrc = src
				pickShare = raw
				break
			}
			delete(sl.rawShares, pickSrc)
			sl.verifyingCount++
			initialJobs = append(initialJobs, verifyJob{
				idx:    it.idx,
				source: pickSrc,
				share:  pickShare,
				parsed: it.parsed,
			})
		}
	}
	if est.pendingCount == 0 && !est.allDone {
		est.allDone = true
		close(est.doneCh)
	}
	doneCh := est.doneCh
	e.mu.Unlock()

	// Multicast our own DEC(ep, j, self, e_{j,self}) shares for all valid selected ciphertexts j in S.
	for k := range items {
		it := &items[k]
		if !it.valid || len(it.myShare) == 0 {
			continue
		}
		decMsg := message.PBMessage{
			Mtype:    message.TPKE_DEC,
			Epoch:    ep,
			Source:   e.nodeID,
			Sender:   int64(it.idx),
			SigShare: it.myShare,
		}
		if raw, err := decMsg.Serialize(); err == nil {
			e.transport.Broadcast(e.proto, raw)
		}
	}

	for _, jb := range initialJobs {
		e.runShareVerification(ep, jb.idx, jb.source, jb.share, jb.parsed, threshold)
	}

	select {
	case <-doneCh:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	e.mu.Lock()
	out := make(map[int][]byte, len(indices))
	if cur := e.epochs[ep]; cur != nil {
		for _, idx := range indices {
			if sl := cur.slots[idx]; sl != nil && !sl.invalidCT && sl.plaintext != nil {
				cp := make([]byte, len(sl.plaintext))
				copy(cp, sl.plaintext)
				out[idx] = cp
			}
		}
	}
	e.mu.Unlock()
	return out, nil
}

func (e *Engine) enqueueIncomingShare(ep int, idx int, source int64, shareBytes []byte, threshold int) {
	if ep <= 0 || idx < 0 || idx >= e.n || source < 0 || int(source) >= e.n || len(shareBytes) != bls.TPKEShareSize {
		return
	}

	var startVerify bool
	var parsed *bls.ParsedTPKECiphertext
	var shareCopy []byte

	e.mu.Lock()
	if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	est := e.getEpochLocked(ep)
	sl := e.getSlotLocked(est, idx)
	if sl.decDone || sl.combining || sl.invalidCT || sl.seenSenders[source] {
		e.mu.Unlock()
		return
	}
	sl.seenSenders[source] = true
	shareCopy = make([]byte, bls.TPKEShareSize)
	copy(shareCopy, shareBytes)

	if !sl.registered || sl.parsed == nil || len(sl.verified)+sl.verifyingCount >= threshold {
		sl.rawShares[source] = shareCopy
	} else {
		sl.verifyingCount++
		parsed = sl.parsed
		startVerify = true
	}
	e.mu.Unlock()

	if startVerify {
		e.runShareVerification(ep, idx, source, shareCopy, parsed, threshold)
	}
}

func (e *Engine) runShareVerification(
	ep int,
	idx int,
	source int64,
	shareBytes []byte,
	parsed *bls.ParsedTPKECiphertext,
	threshold int,
) {
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return
	}

	curSource := source
	curShare := shareBytes

	for {
		pt, ok := blsKS.TPKEVerifyShareParsed(curSource, parsed, curShare)

		var doCombine bool
		var sharesSnap map[int64]bls12381.G2Affine
		var hasFallback bool
		var nextSrc int64
		var nextShare []byte

		e.mu.Lock()
		if e.minActiveEpoch > 0 && ep < e.minActiveEpoch {
			e.mu.Unlock()
			return
		}
		est := e.getEpochLocked(ep)
		sl := e.getSlotLocked(est, idx)
		if sl.verifyingCount > 0 {
			sl.verifyingCount--
		}
		if sl.decDone || sl.invalidCT || sl.parsed == nil {
			e.mu.Unlock()
			return
		}
		if ok {
			sl.verified[curSource] = pt
		}
		if len(sl.verified) >= threshold && !sl.combining {
			sl.combining = true
			doCombine = true
			sharesSnap = make(map[int64]bls12381.G2Affine, len(sl.verified))
			for id, p := range sl.verified {
				sharesSnap[id] = p
			}
		} else if !sl.combining && len(sl.verified)+sl.verifyingCount < threshold && len(sl.rawShares) > 0 {
			// An invalid share failed pairing check; pull a buffered backup share from another replica.
			for src, raw := range sl.rawShares {
				nextSrc = src
				nextShare = raw
				break
			}
			delete(sl.rawShares, nextSrc)
			sl.verifyingCount++
			hasFallback = true
		}
		e.mu.Unlock()

		if doCombine {
			plain, decOK := blsKS.TPKECombineAndDecryptParsed(parsed, sharesSnap)
			if !decOK {
				plain = nil
			}
			e.mu.Lock()
			if cur := e.epochs[ep]; cur != nil {
				if curSL := cur.slots[idx]; curSL != nil {
					e.markSlotFinishedLocked(cur, idx, curSL, plain)
				}
			}
			e.mu.Unlock()
			return
		}
		if !hasFallback {
			return
		}
		curSource = nextSrc
		curShare = nextShare
	}
}

// HandleMsg processes an authenticated wire message carrying a TPKE_DEC share.
func (e *Engine) HandleMsg(raw []byte) {
	env, ok := message.UnwrapMAC(raw)
	if !ok {
		return
	}
	msg, err := message.DeserializePBMessage(env.Msg)
	if err != nil || msg.Mtype != message.TPKE_DEC {
		return
	}
	if msg.Source < 0 || int(msg.Source) >= e.n {
		return
	}
	if !message.VerifyEnvelopeMAC(e.crypto, msg.Source, env) {
		e.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Authentication Error] invalid TPKE DEC MAC from node %d", msg.Source))
		return
	}
	blsKS := e.crypto.BLS()
	if blsKS == nil {
		return
	}
	threshold := blsKS.TPKEThreshold()
	if threshold <= 0 {
		threshold = e.q.SQuorumSize()
	}
	e.enqueueIncomingShare(msg.Epoch, int(msg.Sender), msg.Source, msg.SigShare, threshold)
}
