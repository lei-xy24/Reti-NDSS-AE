package dumbomvba

import (
	"context"
	"fmt"
	"bftlib/src/broadcast/apdb"
	"bftlib/src/mvba/smvba"
	"bftlib/src/utils"
	"sync"

	"github.com/vmihailenco/msgpack"
)

const MaxAttemptsStride = 1000

// Engine implements Dumbo-MVBA (PODC '20 / JUMBO Section VI Fig. 14):
//   1. Disperse large input once via APDB.PD -> compact ~90-byte Lock.
//   2. Agree on a valid Lock via sMVBA (O(n^2) messages on O(1)-size inputs).
//   3. Reconstruct only the single winning payload via APDB.RC and verify external validity;
//      if a Byzantine dealer dispersed invalid data, exclude that dealer and repeat step 2.
type epochTimings struct {
	pdMs    int64
	smvbaMs int64
	rcMs    int64
}

type Engine struct {
	n     int
	apdb  *apdb.Engine
	smvba *smvba.Engine

	mu      sync.Mutex
	timings map[int]epochTimings
}

func NewEngine(n int, apdbEngine *apdb.Engine, smvbaEngine *smvba.Engine) *Engine {
	return &Engine{
		n:       n,
		apdb:    apdbEngine,
		smvba:   smvbaEngine,
		timings: make(map[int]epochTimings),
	}
}

func (e *Engine) ProposeAndWait(
	ctx context.Context,
	epoch int,
	payload []byte,
	validatePayload func([]byte) bool,
) ([]byte, error) {
	if validatePayload != nil && !validatePayload(payload) {
		return nil, fmt.Errorf("local Dumbo-MVBA input failed external predicate at epoch %d", epoch)
	}

	t0 := utils.MakeTimestamp()
	myLock, err := e.apdb.Disperse(ctx, epoch, payload)
	if err != nil {
		return nil, err
	}
	rawMyLock, err := msgpack.Marshal(myLock)
	if err != nil {
		return nil, err
	}
	pdDur := utils.MakeTimestamp() - t0
	if pdDur < 0 {
		pdDur = 0
	}

	var smvbaDurSum int64
	var rcDurSum int64

	excluded := make(map[int64]bool)
	for attempt := 0; attempt < e.n; attempt++ {
		excludedSnap := make(map[int64]bool, len(excluded))
		for k, v := range excluded {
			excludedSnap[k] = v
		}

		tS := utils.MakeTimestamp()
		smvbaID := epoch*MaxAttemptsStride + attempt + 1
		decidedLockRaw, err := e.smvba.ProposeAndWait(ctx, smvbaID, rawMyLock, func(raw []byte) bool {
			var lk apdb.Lock
			if err := msgpack.Unmarshal(raw, &lk); err != nil {
				return false
			}
			return e.apdb.ValidateLock(epoch, lk, excludedSnap)
		})
		if err != nil {
			return nil, err
		}
		if d := utils.MakeTimestamp() - tS; d > 0 {
			smvbaDurSum += d
		}

		var winningLock apdb.Lock
		if err := msgpack.Unmarshal(decidedLockRaw, &winningLock); err != nil {
			return nil, fmt.Errorf("failed to decode decided APDB lock: %w", err)
		}

		tR := utils.MakeTimestamp()
		reconstructed, ok, err := e.apdb.Recast(ctx, epoch, winningLock)
		if err != nil {
			return nil, err
		}
		if d := utils.MakeTimestamp() - tR; d > 0 {
			rcDurSum += d
		}
		if ok && (validatePayload == nil || validatePayload(reconstructed)) {
			e.mu.Lock()
			e.timings[epoch] = epochTimings{
				pdMs:    pdDur,
				smvbaMs: smvbaDurSum,
				rcMs:    rcDurSum,
			}
			e.mu.Unlock()
			return reconstructed, nil
		}

		// Byzantine dealer dispersed garbage or predicate-invalid payload: exclude and retry sMVBA.
		excluded[winningLock.Dealer] = true
	}

	return nil, fmt.Errorf("Dumbo-MVBA exhausted all %d attempts at epoch %d", e.n, epoch)
}

// GetEpochTimings returns (pdMs, smvbaMs, rcMs, ok) for JUMBO BreakdownLog calculation.
func (e *Engine) GetEpochTimings(epoch int) (int64, int64, int64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	tm, ok := e.timings[epoch]
	if !ok {
		return 0, 0, 0, false
	}
	return tm.pdMs, tm.smvbaMs, tm.rcMs, true
}

func (e *Engine) ClearEpoch(oldEpoch int) {
	if oldEpoch <= 0 {
		return
	}
	e.mu.Lock()
	for ep := range e.timings {
		if ep <= oldEpoch {
			delete(e.timings, ep)
		}
	}
	e.mu.Unlock()
	e.apdb.ClearEpoch(oldEpoch)
	e.smvba.ClearInstancesBefore((oldEpoch + 1) * MaxAttemptsStride)
}
