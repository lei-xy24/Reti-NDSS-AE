package pb

import (
	"bytes"
	"context"
	"fmt"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/communication"
	"bftlib/src/cryptolib"
	"bftlib/src/message"
	"time"
)

type pullState struct {
	expectedHash []byte
	shardsByRoot map[string][][]byte
	countByRoot  map[string]int
	seenHelper   map[int64]bool
	closed       bool
	ready        chan struct{}
}

func (st *pbState) notifyPullReadyIfMatchedLocked() {
	if st.pull != nil && !st.pull.closed && len(st.value) > 0 && bytes.Equal(st.valHash, st.pull.expectedHash) {
		st.pull.closed = true
		st.pull.shardsByRoot = nil
		close(st.pull.ready)
	}
}

func newPullState(expectedHash []byte) *pullState {
	hCopy := make([]byte, len(expectedHash))
	copy(hCopy, expectedHash)
	return &pullState{
		expectedHash: hCopy,
		shardsByRoot: make(map[string][][]byte),
		countByRoot:  make(map[string]int),
		seenHelper:   make(map[int64]bool),
		ready:        make(chan struct{}),
	}
}

// WaitOrPullValue returns the payload for (epoch, sender) matching expectedHash immediately if present locally,
// or executes sDumbo Algorithm 1 lines 16-36 RS+Merkle CallHelp/Help recovery otherwise.
func (e *Engine) WaitOrPullValue(ctx context.Context, epoch int, sender int64, expectedHash []byte) ([]byte, error) {
	if val, ok := e.GetStoredValue(epoch, sender, expectedHash); ok {
		return val, nil
	}
	if len(expectedHash) == 0 {
		return nil, fmt.Errorf("cannot pull PB value without expected hash")
	}

	k := pbKey{epoch: epoch, sender: sender}
	var shouldBroadcastReq bool
	var readyCh chan struct{}

	e.mu.Lock()
	if e.minActiveEpoch > 0 && epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return nil, fmt.Errorf("stale PB epoch %d", epoch)
	}
	st := e.getOrCreateLocked(k)
	if len(st.value) > 0 && bytes.Equal(st.valHash, expectedHash) {
		cp := make([]byte, len(st.value))
		copy(cp, st.value)
		e.mu.Unlock()
		return cp, nil
	}
	if st.pull == nil {
		st.pull = newPullState(expectedHash)
		shouldBroadcastReq = true
	}
	readyCh = st.pull.ready
	e.mu.Unlock()

	hCopy := make([]byte, len(expectedHash))
	copy(hCopy, expectedHash)
	req := message.PBMessage{
		Mtype:  message.DATA_HELP_REQ,
		Domain: e.domain,
		Epoch:  epoch,
		Source: e.nodeID,
		Sender: sender,
		Hash:   hCopy,
	}
	var rawReq []byte
	if r, err := req.Serialize(); err == nil {
		rawReq = r
	}
	if shouldBroadcastReq && len(rawReq) > 0 && e.transport != nil {
		e.transport.Broadcast(e.proto, rawReq)
	}

	retryInterval := 200 * time.Millisecond
	if communication.IsInMemoryTransport(e.transport) {
		retryInterval = 50 * time.Millisecond
	}
	ticker := time.NewTicker(retryInterval)
	defer ticker.Stop()

	for {
		select {
		case <-readyCh:
			val, ok := e.GetStoredValue(epoch, sender, expectedHash)
			if !ok {
				return nil, fmt.Errorf("PB pull closed without value for (%d, %d)", epoch, sender)
			}
			return val, nil
		case <-ticker.C:
			if val, ok := e.GetStoredValue(epoch, sender, expectedHash); ok {
				return val, nil
			}
			if len(rawReq) > 0 && e.transport != nil {
				e.transport.Broadcast(e.proto, rawReq)
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (e *Engine) handleHelpReq(msg message.PBMessage) {
	if len(msg.Hash) == 0 {
		return
	}
	k := pbKey{epoch: msg.Epoch, sender: msg.Sender}
	e.mu.Lock()
	var cachedRoot, cachedFrag, val []byte
	if st, exists := e.states[k]; exists && len(st.value) > 0 && bytes.Equal(st.valHash, msg.Hash) {
		if len(st.cachedHelpRoot) > 0 && len(st.cachedHelpFrag) > 0 {
			cachedRoot = st.cachedHelpRoot
			cachedFrag = st.cachedHelpFrag
		} else {
			val = make([]byte, len(st.value))
			copy(val, st.value)
		}
	} else if arch, ok := e.archived[k]; ok && len(arch.value) > 0 && bytes.Equal(arch.valHash, msg.Hash) {
		if len(arch.cachedHelpRoot) > 0 && len(arch.cachedHelpFrag) > 0 {
			cachedRoot = arch.cachedHelpRoot
			cachedFrag = arch.cachedHelpFrag
		} else {
			val = make([]byte, len(arch.value))
			copy(val, arch.value)
		}
	}
	e.mu.Unlock()

	if len(cachedRoot) == 0 && len(val) == 0 {
		return
	}
	root := cachedRoot
	fragBytes := cachedFrag
	if len(fragBytes) == 0 {
		dataShards := e.q.SQuorumSize()
		shards, encOK := ecrbc.ErasureEncoding(val, dataShards, e.n)
		if !encOK || int(e.nodeID) >= len(shards) {
			return
		}
		var proofs [][][]byte
		root, proofs = cryptolib.BuildMerkleTree(shards)
		frag := message.FragMessage{
			RawData:      shards[int(e.nodeID)],
			MerkleBranch: proofs[int(e.nodeID)],
		}
		var serErr error
		fragBytes, serErr = frag.Serialize()
		if serErr != nil {
			return
		}
		e.mu.Lock()
		if st2, ok2 := e.states[k]; ok2 && len(st2.cachedHelpFrag) == 0 {
			st2.cachedHelpRoot = root
			st2.cachedHelpFrag = fragBytes
		} else if arch2, ok3 := e.archived[k]; ok3 && len(arch2.cachedHelpFrag) == 0 {
			arch2.cachedHelpRoot = root
			arch2.cachedHelpFrag = fragBytes
			e.archivedBytes += int64(len(fragBytes))
		}
		e.mu.Unlock()
	}
	resp := message.PBMessage{
		Mtype:  message.DATA_HELP_RESP,
		Domain: e.domain,
		Epoch:  msg.Epoch,
		Source: e.nodeID,
		Sender: msg.Sender,
		Hash:   msg.Hash,
		Root:   root,
		Value:  fragBytes,
	}
	if raw, err := resp.Serialize(); err == nil {
		e.transport.SendTo(msg.Source, e.proto, raw)
	}
}

func (e *Engine) handleHelpResp(msg message.PBMessage) {
	if len(msg.Root) == 0 || len(msg.Value) == 0 || len(msg.Hash) == 0 {
		return
	}
	frag, err := message.DeserializeFragMessage(msg.Value)
	if err != nil || len(frag.RawData) == 0 {
		return
	}
	if !cryptolib.VerifyMerkleProof(msg.Root, int(msg.Source), e.n, frag.RawData, frag.MerkleBranch) {
		return
	}

	k := pbKey{epoch: msg.Epoch, sender: msg.Sender}
	dataShards := e.q.SQuorumSize()

	e.mu.Lock()
	if e.minActiveEpoch > 0 && msg.Epoch < e.minActiveEpoch {
		e.mu.Unlock()
		return
	}
	st, ok := e.states[k]
	if !ok || st.pull == nil {
		e.mu.Unlock()
		return
	}
	ps := st.pull
	if ps.closed {
		e.mu.Unlock()
		return
	}
	if len(st.value) > 0 && bytes.Equal(st.valHash, ps.expectedHash) {
		st.notifyPullReadyIfMatchedLocked()
		e.mu.Unlock()
		return
	}
	if !bytes.Equal(msg.Hash, ps.expectedHash) || ps.seenHelper[msg.Source] {
		e.mu.Unlock()
		return
	}
	ps.seenHelper[msg.Source] = true

	rKey := string(msg.Root)
	row := ps.shardsByRoot[rKey]
	if row == nil {
		row = make([][]byte, e.n)
		ps.shardsByRoot[rKey] = row
	}
	if row[int(msg.Source)] == nil {
		cp := make([]byte, len(frag.RawData))
		copy(cp, frag.RawData)
		row[int(msg.Source)] = cp
		ps.countByRoot[rKey]++
	}
	if ps.countByRoot[rKey] < dataShards {
		e.mu.Unlock()
		return
	}
	shardsCopy := make([][]byte, e.n)
	for idx := 0; idx < e.n; idx++ {
		if row[idx] != nil {
			cp := make([]byte, len(row[idx]))
			copy(cp, row[idx])
			shardsCopy[idx] = cp
		}
	}
	expected := make([]byte, len(ps.expectedHash))
	copy(expected, ps.expectedHash)
	e.mu.Unlock()

	_, decoded, decOK := ecrbc.DecodeData(shardsCopy, dataShards, e.n)
	if !decOK || !bytes.Equal(cryptolib.GenHash(decoded), expected) {
		return
	}

	e.mu.Lock()
	st = e.getOrCreateLocked(k)
	alreadyDone := len(st.value) > 0 && bytes.Equal(st.valHash, expected)
	if !alreadyDone {
		st.gotVal = true
		st.valHash = expected
		st.value = decoded
	}
	st.notifyPullReadyIfMatchedLocked()
	e.mu.Unlock()
}
