package consensus

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"bftlib/src/aba/coin"
	"bftlib/src/aba/hbbft"
	"bftlib/src/aba/mba"
	"bftlib/src/aba/pisa"
	"bftlib/src/apid"
	"bftlib/src/broadcast"
	"bftlib/src/broadcast/apdb"
	"bftlib/src/broadcast/avwbrbc"
	"bftlib/src/broadcast/ecrbc"
	"bftlib/src/broadcast/pb"
	"bftlib/src/broadcast/pcbw"
	"bftlib/src/broadcast/prbc"
	"bftlib/src/broadcast/qcbroadcast"
	"bftlib/src/broadcast/ra"
	"bftlib/src/broadcast/tpke"
	"bftlib/src/broadcast/wbrbc"
	"bftlib/src/broadcast/wrbc"
	"bftlib/src/communication"
	"bftlib/src/config"
	"bftlib/src/cryptolib"
	"bftlib/src/dag/mysticeti"
	"bftlib/src/logging"
	"bftlib/src/message"
	"bftlib/src/mvba/ckpsmvba"
	"bftlib/src/mvba/constmvba"
	"bftlib/src/mvba/dumbomvba"
	"bftlib/src/mvba/finmvbaq"
	"bftlib/src/mvba/smvba"
	"bftlib/src/quorum"
	"bftlib/src/utils"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type ConsensusType int

const (
	ProtoConst ConsensusType = 17
	FINNG      ConsensusType = 18
	Dumbo      ConsensusType = 19
	SDumbo     ConsensusType = 20
	DumboNG    ConsensusType = 21
	JUMBO      ConsensusType = 22
	RetiBFT    ConsensusType = 24
	SQ         ConsensusType = 25
	RetiBFTOpt  ConsensusType = 26
	Mysticeti   ConsensusType = 27
	RetiBFTFast ConsensusType = 28
)

const KeepHistoryEpochs = 5

// EpochOutcome records the deterministic ACS output of a completed epoch.
type EpochOutcome struct {
	Epoch         int
	DecidedVector []int
	OutputSize    int
	Payloads      [][]byte
	Requests      [][]byte
	LatencyMs     int64
}

// Replica encapsulates a complete BFT replica instance across all supported consensus protocols without global mutable state.
type Replica struct {
	ctx       context.Context
	cancel    context.CancelFunc
	id        int64
	iid       int
	idStr     string
	n         int
	members   []int
	cfg       *config.Config
	q         quorum.Params
	crypto    *cryptolib.Crypto
	transport communication.Transport
	log       *logging.Logger

	consensusType ConsensusType
	queue         *RequestQueue

	broadcaster broadcast.Broadcaster
	wrbc        *wrbc.Engine
	wbrbc       *wbrbc.Engine
	avwbrbc     *avwbrbc.Engine
	prbc        *prbc.Engine
	tpke        *tpke.Engine
	sdumboPB    *pb.Engine
	qcbc        *qcbroadcast.Engine
	apdb        *apdb.Engine
	ctRA        *ra.CTEngine
	optCTRA     *ra.OptCTEngine
	fastCTRA    *ra.FastCTEngine
	optAPID     *apid.OptimizedEngine
	lazyOptAPID *apid.LazyOptimizedEngine
	fastAPID    *apid.FastAPIDEngine
	pcbw        *pcbw.Engine
	mba         *mba.Engine
	coin        *coin.Engine
	highCoin    *coin.Engine
	aba         *pisa.Engine
	hbbftABA    *hbbft.Engine
	mvba        *constmvba.Engine
	finmvbaq    *finmvbaq.Engine
	ckps        *ckpsmvba.Engine
	smvba       *smvba.Engine
	dumbomvba   *dumbomvba.Engine
	mysticeti   *mysticeti.Engine

	mu              sync.Mutex
	rbcCond         *sync.Cond
	minActiveEpoch  int
	deliveredRBC    map[int]map[int]bool
	sdumboFinals       map[int]map[int]*sdumboFinalCert
	outcomes           map[int]*EpochOutcome
	outcomeWaiters     map[int]chan struct{}
	outcomeSubs        map[int][]chan *EpochOutcome
	serialPeerWakeCh   chan struct{}
	serialMaxPeerEpoch int

	ngMu                  sync.Mutex
	ngCond                *sync.Cond
	ngCurrent             []int
	ngLastReqSize         int
	ngLastSelfBroadcastMs int64
	ngPrevCommitMs        int64
	ngSelfSlotStartMs     map[int]int64
	ngEpochStartMs        map[int]int64
	ngTransDurMs          map[int]int64
	ngBroadcasterDone     chan struct{}
	finngOrderedSelf      int
	qcOrderedSelf         int
	benchmarkMode         bool
	committedEpochs       atomic.Int64
	retiWakeCh           chan struct{}
	retiW                []int
	retiConsensusLE      int
	retiMyLastTxEpoch    int
	retiMaxPeerSlot      int
	retiContigDispersed  []int
	retiMinDispersedSlot []int
	retiDispersedSlots   []map[int]struct{}
	retiRepSenders       map[int]map[int64]struct{}
	retiR                map[int]bool
	retiMinRepEpoch      int
	retiPeerSlotCount    map[int]int
	retiPeerLastTxSlot   []int
	retiLastPickedLE     []int
	retiSafeCap          []int
	reti24MaxBundle      int

	sqWakeCh           chan struct{}
	sqDelivered        []int
	sqDeliveredHash    [][]byte
	sqActivePull       *sqPullTarget
	sqFallbackSlot     []int
	sqSkipDrainUpTo    []int
	sqOrderEpoch       int
	sqMyLastTxEpoch    int
	sqMinExchangeEpoch int
	sqExchanges        map[int]*sqExchangeState
	sqProposeStartMs   map[int]int64
	sqSelfTxStartMs    map[int]int64

	startOnce sync.Once
	stopOnce  sync.Once
	loopDone  chan struct{}
}

var _ communication.ReplicaHandler = (*Replica)(nil)

func NewReplica(
	parentCtx context.Context,
	replicaID string,
	cfg *config.Config,
	crypto *cryptolib.Crypto,
	transport communication.Transport,
	logger *logging.Logger,
) (*Replica, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	id64, err := utils.StringToInt64(replicaID)
	if err != nil {
		return nil, fmt.Errorf("invalid replica ID %q: %w", replicaID, err)
	}
	iid, err := utils.StringToInt(replicaID)
	if err != nil {
		return nil, fmt.Errorf("invalid replica int ID %q: %w", replicaID, err)
	}
	if cfg == nil {
		return nil, fmt.Errorf("nil configuration")
	}
	if logger == nil {
		logger = logging.NewDiscardLogger()
	}

	n := cfg.NumReplicas()
	members := utils.CopyIntSlice(cfg.Members)
	if len(members) == 0 {
		members = make([]int, n)
		for i := 0; i < n; i++ {
			members[i] = i
		}
	}
	q := quorum.NewParams(n)
	ctx, cancel := context.WithCancel(parentCtx)

	r := &Replica{
		ctx:            ctx,
		cancel:         cancel,
		id:             id64,
		iid:            iid,
		idStr:          replicaID,
		n:              n,
		members:        members,
		cfg:            cfg,
		q:              q,
		crypto:         crypto,
		transport:      transport,
		log:            logger,
		consensusType:     ConsensusType(cfg.Consensus),
		queue:             NewRequestQueue(cfg.MaxBatchSize),
		deliveredRBC:      make(map[int]map[int]bool),
		sdumboFinals:      make(map[int]map[int]*sdumboFinalCert),
		outcomes:          make(map[int]*EpochOutcome),
		outcomeWaiters:    make(map[int]chan struct{}),
		outcomeSubs:       make(map[int][]chan *EpochOutcome),
		serialPeerWakeCh:  make(chan struct{}, 1),
		ngCurrent:         make([]int, n),
		ngSelfSlotStartMs: make(map[int]int64),
		ngEpochStartMs:    make(map[int]int64),
		ngTransDurMs:      make(map[int]int64),
		ngBroadcasterDone: make(chan struct{}),
		loopDone:          make(chan struct{}),
	}
	r.rbcCond = sync.NewCond(&r.mu)
	r.ngCond = sync.NewCond(&r.ngMu)

	r.coin = coin.NewEngine(id64, n, q, crypto, transport, logger, cfg.Verbose)
	r.aba = pisa.NewEngine(ctx, id64, n, cfg, q, crypto, transport, r.coin, logger, true)

	switch r.consensusType {
	case ProtoConst:
		ec := ecrbc.NewEngine(id64, n, crypto, transport, logger, cfg.Verbose)
		ec.SetDeliveryHandler(r.onRBCDeliver)
		r.broadcaster = ec
		r.wrbc = wrbc.NewEngine(id64, n, crypto, transport, logger, cfg.Verbose)
		r.mvba = constmvba.NewEngine(
			ctx, id64, n, members, q, crypto, transport,
			r.wrbc, r.coin, r.aba, logger, cfg.Verbose, cfg.SleepTimer,
		)
	case FINNG:
		wb := wbrbc.NewEngine(id64, n, crypto, transport, logger, cfg.Verbose, cfg.FairnessBeta)
		wb.SetProgressHandler(r.onWBRBCProgress)
		r.wbrbc = wb
		avw := avwbrbc.NewEngine(id64, n, crypto, transport, logger, cfg.Verbose, cfg.FairnessBeta)
		r.avwbrbc = avw
		r.finmvbaq = finmvbaq.NewEngine(
			ctx, id64, n, members, q, crypto, transport,
			avw, r.coin, r.aba, logger, cfg.Verbose,
		)
	case Dumbo:
		if crypto == nil || crypto.BLS() == nil {
			cancel()
			return nil, fmt.Errorf("consensus Dumbo (19) requires BLS12-381 keys (run bin/keygen first)")
		}
		ec := ecrbc.NewEngine(id64, n, crypto, transport, logger, cfg.Verbose)
		ec.SetDeliveryHandler(r.onRBCDeliver)
		r.broadcaster = ec
		r.prbc = prbc.NewEngine(id64, n, members, crypto, transport, logger)
		r.tpke = tpke.NewEngine(id64, n, message.RBC, crypto, transport, logger)
		r.hbbftABA = hbbft.NewEngine(ctx, id64, n, cfg, q, crypto, transport, r.coin, logger)
		r.ckps = ckpsmvba.NewEngine(ctx, id64, n, crypto, transport, r.coin, r.hbbftABA, r.validateDumboProposal, logger)
	case SDumbo:
		if crypto == nil || crypto.BLS() == nil || crypto.ECDSA() == nil {
			cancel()
			return nil, fmt.Errorf("consensus sDumbo (20) requires BLS12-381 coin keys and ECDSA QC keys (run bin/keygen first)")
		}
		dataPB := pb.NewEngineWithMode(id64, n, sdumboDataDomain, message.ECRBC, pb.QCModeECDSA, crypto, transport, logger)
		dataPB.SetFinalHandler(r.onSDumboDataFinal)
		r.sdumboPB = dataPB
		r.tpke = tpke.NewEngine(id64, n, message.RBC, crypto, transport, logger)
		r.smvba = smvba.NewEngineWithMode(ctx, id64, n, smvba.QCModeECDSA, crypto, transport, logger)
	case DumboNG:
		if crypto == nil || crypto.BLS() == nil || crypto.ECDSA() == nil {
			cancel()
			return nil, fmt.Errorf("consensus Dumbo-NG (21) requires BLS12-381 coin keys and ECDSA QC keys (run bin/keygen first)")
		}
		qb := qcbroadcast.NewEngineWithMode(id64, n, qcbroadcast.QCModeECDSA, crypto, transport, logger, cfg.Verbose, cfg.FairnessBeta)
		qb.SetProgressHandler(r.onQCBroadcastProgress)
		r.qcbc = qb
		r.smvba = smvba.NewEngineWithMode(ctx, id64, n, smvba.QCModeECDSA, crypto, transport, logger)
	case JUMBO:
		if crypto == nil || crypto.BLS() == nil {
			cancel()
			return nil, fmt.Errorf("consensus JUMBO (22) requires BLS12-381 keys (run bin/keygen first)")
		}
		qb := qcbroadcast.NewEngineWithMode(id64, n, qcbroadcast.QCModeKOSKBLS, crypto, transport, logger, cfg.Verbose, cfg.FairnessBeta)
		qb.SetProgressHandler(r.onQCBroadcastProgress)
		r.qcbc = qb
		r.apdb = apdb.NewEngine(id64, n, crypto, transport, logger)
		r.smvba = smvba.NewEngineWithMode(ctx, id64, n, smvba.QCModeKOSKBLS, crypto, transport, logger)
		r.dumbomvba = dumbomvba.NewEngine(n, r.apdb, r.smvba)
	case RetiBFT:
		if crypto == nil || crypto.ECDSA() == nil || crypto.HighPRF() == nil {
			cancel()
			return nil, fmt.Errorf("consensus Reti-BFT (24) requires ECDSA and high-threshold PRF keys (run bin/keygen first)")
		}
		r.retiWakeCh = make(chan struct{}, 1)
		r.retiW = make([]int, n)
		for i := 0; i < n; i++ {
			r.retiW[i] = 1
		}
		r.retiContigDispersed = make([]int, n)
		r.retiMinDispersedSlot = make([]int, n)
		r.retiDispersedSlots = make([]map[int]struct{}, n)
		r.retiRepSenders = make(map[int]map[int64]struct{})
		r.retiR = make(map[int]bool)
		r.retiPeerLastTxSlot = make([]int, n)
		r.highCoin = coin.NewHighThresholdEngine(id64, n, q, crypto.HighPRF(), transport, logger, cfg.Verbose)
		r.ctRA = ra.NewCTEngine(id64, n, message.RBC, crypto, transport, logger)
		r.optAPID = apid.NewOptimizedEngine(id64, n, message.ECRBC, crypto, transport, r.ctRA, r.aba, logger)
		r.optAPID.SetDispersedHandler(r.onRetiBFTDispersed)
		r.optAPID.SetBundleValidator(r.validateRetiBFTBundle)
	case RetiBFTOpt:
		if crypto == nil || crypto.ECDSA() == nil || crypto.HighPRF() == nil {
			cancel()
			return nil, fmt.Errorf("consensus Reti-BFT-Opt (26) requires ECDSA and high-threshold PRF keys (run bin/keygen first)")
		}
		r.retiWakeCh = make(chan struct{}, 1)
		r.retiW = make([]int, n)
		for i := 0; i < n; i++ {
			r.retiW[i] = 1
		}
		r.retiContigDispersed = make([]int, n)
		r.retiMinDispersedSlot = make([]int, n)
		r.retiDispersedSlots = make([]map[int]struct{}, n)
		r.retiRepSenders = make(map[int]map[int64]struct{})
		r.retiR = make(map[int]bool)
		r.retiPeerLastTxSlot = make([]int, n)
		r.highCoin = coin.NewHighThresholdEngine(id64, n, q, crypto.HighPRF(), transport, logger, cfg.Verbose)
		r.optCTRA = ra.NewOptCTEngine(id64, n, message.RBC, message.MVBA, crypto, transport, logger)
		r.lazyOptAPID = apid.NewLazyOptimizedEngine(id64, n, message.ECRBC, message.MVBA, crypto, transport, r.optCTRA, r.aba, logger)
		if !communication.IsInMemoryTransport(transport) && !isRemoteWANConfig(cfg) {
			r.lazyOptAPID.SetRetentionBudget(3, 8, 128*1024*1024)
		}
		r.lazyOptAPID.SetDispersedHandler(r.onRetiBFTDispersed)
		r.lazyOptAPID.SetBundleValidator(r.validateRetiBFTBundle)
	case RetiBFTFast:
		if crypto == nil || crypto.ECDSA() == nil || crypto.HighPRF() == nil {
			cancel()
			return nil, fmt.Errorf("consensus Reti-BFT-Fast (28) requires ECDSA and high-threshold PRF keys (run bin/keygen first)")
		}
		r.retiWakeCh = make(chan struct{}, 1)
		r.retiW = make([]int, n)
		for i := 0; i < n; i++ {
			r.retiW[i] = 1
		}
		r.retiContigDispersed = make([]int, n)
		r.retiMinDispersedSlot = make([]int, n)
		r.retiDispersedSlots = make([]map[int]struct{}, n)
		r.retiRepSenders = make(map[int]map[int64]struct{})
		r.retiR = make(map[int]bool)
		r.retiPeerSlotCount = make(map[int]int)
		r.retiPeerLastTxSlot = make([]int, n)
		r.retiLastPickedLE = make([]int, n)
		r.retiSafeCap = make([]int, n)
		r.highCoin = coin.NewHighThresholdEngine(id64, n, q, crypto.HighPRF(), transport, logger, cfg.Verbose)
		r.fastCTRA = ra.NewFastCTEngine(id64, n, message.RBC, message.MVBA, crypto, transport, logger)
		r.fastAPID = apid.NewFastAPIDEngine(id64, n, message.ECRBC, message.MVBA, crypto, transport, r.fastCTRA, r.aba, logger)
		if communication.IsInMemoryTransport(transport) {
			r.fastAPID.SetMissingSlotGrace(4 * time.Millisecond)
		} else if isRemoteWANConfig(cfg) {
			r.fastAPID.SetMissingSlotGrace(600 * time.Millisecond)
			r.fastAPID.SetAdaptiveWANGrace(true)
		} else {
			r.fastAPID.SetMissingSlotGrace(40 * time.Millisecond)
			r.fastAPID.SetAdaptiveWANGrace(true)
			r.fastAPID.SetRetentionBudget(3, 8, 128*1024*1024)
		}
		r.fastAPID.SetDispersedHandler(r.onRetiBFTDispersed)
		r.fastAPID.SetBundleValidator(r.validateRetiBFTBundle)
	case SQ:
		r.aba.SetBiasRoundZero(false)
		r.sqWakeCh = make(chan struct{}, 1)
		r.sqDelivered = make([]int, n)
		r.sqDeliveredHash = make([][]byte, n)
		r.sqFallbackSlot = make([]int, n)
		r.sqSkipDrainUpTo = make([]int, n)
		r.sqExchanges = make(map[int]*sqExchangeState)
		r.sqProposeStartMs = make(map[int]int64)
		r.sqSelfTxStartMs = make(map[int]int64)
		r.pcbw = pcbw.NewEngine(id64, n, message.ECRBC, crypto, transport, logger)
		r.pcbw.SetPeerEpochHandler(r.onSQPeerEpoch)
		r.pcbw.SetSecondaryHandler(r.onSQSecondaryDeliver)
		r.mba = mba.NewEngine(id64, n, message.MVBA, crypto, transport, r.aba, logger)
	case Mysticeti:
		if crypto == nil || crypto.ECDSA() == nil {
			cancel()
			return nil, fmt.Errorf("consensus Mysticeti (27) requires ECDSA keys (run bin/keygen first)")
		}
		r.mysticeti = mysticeti.NewEngine(id64, n, message.ECRBC, message.MVBA, crypto, transport, logger)
		r.mysticeti.SetCommitHandler(r.onMysticetiRoundCommit)
	default:
		cancel()
		return nil, fmt.Errorf("unsupported consensus type %d", cfg.Consensus)
	}

	return r, nil
}

// Start launches the replica's consensus loop(s).
func (r *Replica) Start() {
	r.startOnce.Do(func() {
		if r.consensusType == FINNG {
			go r.runFINNGBroadcaster()
			go r.runFINNGOrderer()
			return
		}
		if r.consensusType == DumboNG {
			go r.runQCBroadcaster()
			go r.runDumboNGOrderer()
			return
		}
		if r.consensusType == JUMBO {
			go r.runQCBroadcaster()
			go r.runJUMBOOrderer()
			return
		}
		if r.consensusType == RetiBFT {
			go r.runRetiBFTTransmitter()
			go r.runRetiBFTOrderer()
			return
		}
		if r.consensusType == RetiBFTOpt {
			go r.runRetiBFTOptTransmitter()
			go r.runRetiBFTOptOrderer()
			return
		}
		if r.consensusType == RetiBFTFast {
			go r.runRetiBFTFastTransmitter()
			go r.runRetiBFTFastOrderer()
			return
		}
		if r.consensusType == SQ {
			go r.runSQProposer()
			go r.runSQOrderer()
			return
		}
		if r.consensusType == Mysticeti {
			go r.runMysticetiLoop()
			return
		}
		close(r.ngBroadcasterDone)
		go r.runLoop()
	})
}

// Stop cancels ongoing operations, wakes waiting conditions, and waits for all replica loops to exit.
func (r *Replica) Stop() {
	r.stopOnce.Do(func() {
		r.cancel()
		r.mu.Lock()
		r.rbcCond.Broadcast()
		r.mu.Unlock()
		r.ngMu.Lock()
		r.ngCond.Broadcast()
		r.ngMu.Unlock()
		<-r.ngBroadcasterDone
		<-r.loopDone
		if r.transport != nil {
			r.transport.Close()
		}
	})
}

func (r *Replica) noteSerialPeerEpoch(ep int) {
	if ep <= 0 {
		return
	}
	woke := false
	r.mu.Lock()
	if ep > r.serialMaxPeerEpoch {
		r.serialMaxPeerEpoch = ep
		woke = true
	}
	r.mu.Unlock()
	if woke && r.serialPeerWakeCh != nil {
		select {
		case r.serialPeerWakeCh <- struct{}{}:
		default:
		}
	}
}

func (r *Replica) serialIdleCarrierGrace() time.Duration {
	if communication.IsInMemoryTransport(r.transport) {
		return 35 * time.Millisecond
	}
	if r.isLoopbackCluster() {
		return 80 * time.Millisecond
	}
	return 200 * time.Millisecond
}

func (r *Replica) sampleSerialQueue() ([][]byte, []uint64, int, bool) {
	if r.consensusType == Dumbo || r.consensusType == SDumbo {
		return r.queue.SampleWindowBatch(r.n)
	}
	return r.queue.PeekFrontBatch()
}

// waitNextSerialProposal non-destructively samples up to maxBatch buffered transactions for epoch ep,
// or emits an empty carrier batch if peer replicas have already entered ep while this replica's local buffer is idle.
func (r *Replica) waitNextSerialProposal(ep int) ([][]byte, []uint64, int, bool) {
	grace := r.serialIdleCarrierGrace()
	for {
		if r.ctx.Err() != nil {
			return nil, nil, 0, false
		}
		if batch, pickedIDs, reqSize, hasTx := r.sampleSerialQueue(); hasTx {
			return batch, pickedIDs, reqSize, true
		}

		r.mu.Lock()
		peerActive := r.serialMaxPeerEpoch >= ep
		r.mu.Unlock()

		if peerActive {
			timer := time.NewTimer(grace)
			select {
			case <-r.queue.NotifyChan():
				timer.Stop()
				if batch, pickedIDs, reqSize, hasTx := r.sampleSerialQueue(); hasTx {
					return batch, pickedIDs, reqSize, true
				}
			case <-timer.C:
				if batch, pickedIDs, reqSize, hasTx := r.sampleSerialQueue(); hasTx {
					return batch, pickedIDs, reqSize, true
				}
				return [][]byte{}, nil, 0, true
			case <-r.ctx.Done():
				timer.Stop()
				return nil, nil, 0, false
			}
			continue
		}

		select {
		case <-r.queue.NotifyChan():
		case <-r.serialPeerWakeCh:
		case <-r.ctx.Done():
			return nil, nil, 0, false
		}
	}
}

func (r *Replica) runLoop() {
	defer close(r.loopDone)

	for ep := 1; ; ep++ {
		batch, pickedIDs, reqSize, ok := r.waitNextSerialProposal(ep)
		if !ok {
			return
		}
		batchSize := len(batch)
		data, err := message.SerializeBatch(batch)
		if err != nil {
			r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] failed to serialize batch: %v", r.id, err))
			ep--
			continue
		}

		r.log.Print(r.cfg.Verbose, logging.NormalLog,
			fmt.Sprintf("*************[Proto=%s] Starting epoch %d (batch=%d)************", r.protocolName(), ep, batchSize))

		switch r.consensusType {
		case ProtoConst:
			if !r.runProtoConstEpoch(ep, data, pickedIDs, batchSize, reqSize) {
				return
			}
		case Dumbo:
			if !r.runDumboEpoch(ep, data, pickedIDs, batchSize, reqSize) {
				return
			}
		case SDumbo:
			if !r.runSDumboEpoch(ep, data, pickedIDs, batchSize, reqSize) {
				return
			}
		}
	}
}

func (r *Replica) protocolName() string {
	switch r.consensusType {
	case ProtoConst:
		return "FIN"
	case FINNG:
		return "FIN-NG"
	case Dumbo:
		return "Dumbo"
	case SDumbo:
		return "sDumbo"
	case DumboNG:
		return "Dumbo-NG"
	case JUMBO:
		return "JUMBO"
	case RetiBFT:
		return "Reti-BFT"
	case RetiBFTOpt:
		return "Reti-BFT-Opt"
	case RetiBFTFast:
		return "Reti-BFT"
	case SQ:
		return "SQ"
	case Mysticeti:
		return "Mysticeti"
	default:
		return "Consensus"
	}
}

func (r *Replica) selfMemberIdx() int {
	for idx, m := range r.members {
		if int64(m) == r.id {
			return idx
		}
	}
	if r.iid >= 0 && r.iid < r.n {
		return r.iid
	}
	return -1
}

func (r *Replica) slidingSlotWindow() int {
	w := 2 * r.n
	if KeepHistorySlots > w {
		w = KeepHistorySlots
	}
	return w
}

// consumeNGSlotTimings computes unified non-residence protocol stage latency (single-slot broadcast confirmation +
// single-round consensus ordering/unpacking, aligned with Reti-BFT transDur + orderDur) and steady-state commit cycle
// duration for parallel multi-chain protocols (FIN-NG, Dumbo-NG, JUMBO).
func (r *Replica) consumeNGSlotTimings(prevSelfSlot int, newSelfSlot int, orderStartMs int64, commitMs int64) (int64, int64, int64) {
	r.ngMu.Lock()
	defer r.ngMu.Unlock()

	selfBcastMs := r.ngLastSelfBroadcastMs
	earliestStartMs := orderStartMs
	var latestSelfStartMs int64

	for s := prevSelfSlot + 1; s <= newSelfSlot; s++ {
		if st, ok := r.ngSelfSlotStartMs[s]; ok {
			if earliestStartMs == 0 || st < earliestStartMs {
				earliestStartMs = st
			}
			if st > latestSelfStartMs {
				latestSelfStartMs = st
			}
			delete(r.ngSelfSlotStartMs, s)
		}
	}
	if selfBcastMs == 0 && latestSelfStartMs > 0 && orderStartMs > latestSelfStartMs {
		selfBcastMs = orderStartMs - latestSelfStartMs
	}
	pruneBefore := newSelfSlot - KeepHistorySlots
	if pruneBefore > 0 {
		for s := range r.ngSelfSlotStartMs {
			if s < pruneBefore {
				delete(r.ngSelfSlotStartMs, s)
			}
		}
	}

	orderDur := commitMs - orderStartMs
	if orderDur < 0 {
		orderDur = 0
	}
	e2eLatMs := selfBcastMs + orderDur

	cycleStart := earliestStartMs
	if r.ngPrevCommitMs > cycleStart {
		cycleStart = r.ngPrevCommitMs
	}
	cycleDurMs := commitMs - cycleStart
	if cycleDurMs <= 0 {
		cycleDurMs = 1
	}
	r.ngPrevCommitMs = commitMs

	return e2eLatMs, cycleDurMs, selfBcastMs
}

func (r *Replica) epochInstanceIDs(ep int) []int {
	ids := make([]int, len(r.members))
	for i, m := range r.members {
		ids[i] = m + r.n*ep
	}
	return ids
}

func (r *Replica) deliveredVecLocked(ep int) []int {
	vec := make([]int, r.n)
	byIns := r.deliveredRBC[ep]
	for idx, m := range r.members {
		if idx < r.n && byIns[m+r.n*ep] {
			vec[idx] = 1
		}
	}
	return vec
}

func (r *Replica) onRBCDeliver(ep int, instanceID int, _ []byte) {
	if ep <= 0 {
		return
	}
	r.mu.Lock()
	if r.minActiveEpoch > 0 && ep < r.minActiveEpoch {
		r.mu.Unlock()
		return
	}
	if r.deliveredRBC[ep] == nil {
		r.deliveredRBC[ep] = make(map[int]bool, r.n)
	}
	if r.deliveredRBC[ep][instanceID] {
		r.mu.Unlock()
		return
	}
	r.deliveredRBC[ep][instanceID] = true
	vec := r.deliveredVecLocked(ep)
	if ep > r.serialMaxPeerEpoch {
		r.serialMaxPeerEpoch = ep
		if r.serialPeerWakeCh != nil {
			select {
			case r.serialPeerWakeCh <- struct{}{}:
			default:
			}
		}
	}
	r.rbcCond.Broadcast()
	r.mu.Unlock()

	if r.mvba != nil {
		r.mvba.UpdateDelivered(ep, vec)
	}
	if r.prbc != nil {
		r.prbc.OnRBCDeliver(ep, int64(instanceID-ep*r.n))
	}
}

func (r *Replica) waitForQuorumRBCs(ep int) ([]int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.deliveredRBC[ep]) < r.q.QuorumSize() {
		if r.ctx.Err() != nil {
			return nil, false
		}
		r.rbcCond.Wait()
	}
	return r.deliveredVecLocked(ep), true
}

func (r *Replica) allSelectedDeliveredLocked(ep int, epochIDs []int, decidedVec []int) bool {
	byIns := r.deliveredRBC[ep]
	for i := 0; i < len(decidedVec) && i < len(epochIDs); i++ {
		if decidedVec[i] == 1 {
			ins := epochIDs[i]
			if !byIns[ins] && !r.broadcaster.QueryStatus(ins) {
				return false
			}
			if byIns != nil {
				byIns[ins] = true
			}
		}
	}
	return true
}

func (r *Replica) waitForSelectedRBCs(ep int, epochIDs []int, decidedVec []int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for !r.allSelectedDeliveredLocked(ep, epochIDs, decidedVec) {
		if r.ctx.Err() != nil {
			return false
		}
		r.rbcCond.Wait()
	}
	return true
}

// finalizeSerialOutcome unpacks the decided plaintext batches for FIN, Dumbo, and sDumbo,
// applies canonical lexicographical ordering when sortCanonical is true (in both normal and benchmark modes),
// removes this replica's own pickedIDs from RequestQueue when ownSelected is true (preserving unselected proposals),
// captures the final end-to-end timestamp t2 after block ordering and queue cleanup, logs metrics, and publishes EpochOutcome.
func (r *Replica) finalizeSerialOutcome(
	ep int,
	decidedVec []int,
	plainByIdx map[int][]byte,
	pickedIDs []uint64,
	sortCanonical bool,
	t1 int64,
	batchSize int,
	reqSize int,
) (*EpochOutcome, int, int64) {
	r.mu.Lock()
	benchMode := r.benchmarkMode
	r.mu.Unlock()

	var payloads [][]byte
	if !benchMode {
		payloads = make([][]byte, 0, r.n)
	}
	var allTxs [][]byte

	selfIdx := r.selfMemberIdx()
	ownSelected := selfIdx >= 0 && selfIdx < len(decidedVec) && decidedVec[selfIdx] == 1

	decidedCount := 0
	nonEmptyBatches := 0
	sampleReqSize := 0
	totalTxs := 0

	for i := 0; i < len(decidedVec) && i < r.n; i++ {
		if decidedVec[i] != 1 {
			continue
		}
		decidedCount++
		raw := plainByIdx[i]
		if raw == nil {
			raw = []byte{}
		}
		if !benchMode {
			payloads = append(payloads, raw)
		}
		if len(raw) > 0 {
			if unpacked, err := message.DeserializeBatch(raw); err == nil && len(unpacked) > 0 {
				nonEmptyBatches++
				if sampleReqSize == 0 {
					sampleReqSize = len(unpacked[0])
				}
				totalTxs += len(unpacked)
				if !benchMode {
					allTxs = append(allTxs, unpacked...)
				}
			}
		}
	}

	if !benchMode && sortCanonical && len(allTxs) > 1 {
		sort.Slice(allTxs, func(a, b int) bool {
			return bytes.Compare(allTxs[a], allTxs[b]) < 0
		})
	}

	// Remove only this replica's own proposed items if selected in S; unselected proposals stay queued.
	r.queue.RemoveCommitted(ownSelected, pickedIDs)

	t2 := utils.MakeTimestamp()
	latency := t2 - t1
	if latency < 0 {
		latency = 0
	}

	var requests [][]byte
	if !benchMode {
		requests = allTxs
	}

	effBatchSize := batchSize
	if effBatchSize <= 0 && nonEmptyBatches > 0 {
		effBatchSize = totalTxs / nonEmptyBatches
	}
	if effBatchSize <= 0 {
		effBatchSize = 1
	}
	effReqSize := reqSize
	if effReqSize <= 0 {
		effReqSize = sampleReqSize
	}

	outcome := &EpochOutcome{
		Epoch:         ep,
		DecidedVector: utils.CopyIntSlice(decidedVec),
		OutputSize:    decidedCount,
		Payloads:      payloads,
		Requests:      requests,
		LatencyMs:     latency,
	}

	if totalTxs > 0 {
		r.committedEpochs.Add(1)
		effLat := latency
		if effLat <= 0 {
			effLat = 1
		}
		tput := int64(totalTxs*1000) / effLat
		tps := int64(r.q.QuorumSize()*effBatchSize*1000) / effLat
		summary := fmt.Sprintf("[Replica %d] *****%s epoch %d ends with %d batches (%d txs), output size %d, latency %d ms, throughput %d, tps %d",
			r.id, r.protocolName(), ep, decidedCount, totalTxs, decidedCount, latency, tput, tps)
		log.Printf("%s", summary)
		r.log.Print(r.cfg.Verbose, logging.NormalLog, summary)
		evalLine := fmt.Sprintf("%d %d %d %d %d %d %d", r.q.FSize(), effBatchSize, tput, tps, latency, effReqSize, decidedCount)
		r.log.Print(true, logging.EvaluationLog, evalLine)
	}

	r.mu.Lock()
	r.outcomes[ep] = outcome
	r.notifyOutcomeWaitersLocked(ep, outcome)
	r.mu.Unlock()

	return outcome, totalTxs, t2
}

func (r *Replica) notifyOutcomeWaitersLocked(ep int, outcome *EpochOutcome) {
	if r.outcomeSubs != nil {
		for _, sub := range r.outcomeSubs[ep] {
			select {
			case sub <- outcome:
			default:
			}
		}
		delete(r.outcomeSubs, ep)
	}
	if ch, ok := r.outcomeWaiters[ep]; ok {
		close(ch)
		delete(r.outcomeWaiters, ep)
	}
}

func (r *Replica) clearHistory(oldEpoch int) {
	if oldEpoch <= 0 {
		return
	}
	r.mu.Lock()
	if oldEpoch+1 > r.minActiveEpoch {
		r.minActiveEpoch = oldEpoch + 1
	}
	delete(r.deliveredRBC, oldEpoch)
	delete(r.sdumboFinals, oldEpoch)
	delete(r.outcomes, oldEpoch)
	if r.outcomeSubs != nil {
		delete(r.outcomeSubs, oldEpoch)
	}
	if ch, ok := r.outcomeWaiters[oldEpoch]; ok {
		close(ch)
		delete(r.outcomeWaiters, oldEpoch)
	}
	r.mu.Unlock()
}

// WaitEpoch blocks until epoch ep finishes and returns its deterministic outcome (for tests and callers).
func (r *Replica) WaitEpoch(ctx context.Context, ep int) (*EpochOutcome, error) {
	r.mu.Lock()
	if out, ok := r.outcomes[ep]; ok && out != nil {
		r.mu.Unlock()
		return out, nil
	}
	if r.minActiveEpoch > 0 && ep < r.minActiveEpoch {
		r.mu.Unlock()
		return nil, fmt.Errorf("epoch %d already pruned from history window", ep)
	}
	if r.outcomeWaiters == nil {
		r.outcomeWaiters = make(map[int]chan struct{})
	}
	ch, ok := r.outcomeWaiters[ep]
	if !ok {
		ch = make(chan struct{})
		r.outcomeWaiters[ep] = ch
	}
	if r.outcomeSubs == nil {
		r.outcomeSubs = make(map[int][]chan *EpochOutcome)
	}
	valCh := make(chan *EpochOutcome, 1)
	r.outcomeSubs[ep] = append(r.outcomeSubs[ep], valCh)
	r.mu.Unlock()

	select {
	case <-ch:
		select {
		case delivered := <-valCh:
			if delivered != nil {
				return delivered, nil
			}
		default:
		}
		r.mu.Lock()
		out := r.outcomes[ep]
		r.mu.Unlock()
		if out == nil {
			return nil, fmt.Errorf("epoch %d already pruned from history window", ep)
		}
		return out, nil
	case <-ctx.Done():
		r.mu.Lock()
		if subs := r.outcomeSubs[ep]; len(subs) > 0 {
			keep := subs[:0]
			for _, sub := range subs {
				if sub != valCh {
					keep = append(keep, sub)
				}
			}
			if len(keep) == 0 {
				delete(r.outcomeSubs, ep)
			} else {
				r.outcomeSubs[ep] = keep
			}
		}
		r.mu.Unlock()
		return nil, ctx.Err()
	}
}

// SetBenchmarkMode enables lightweight outcome retention (omitting bulky committed payload copies in memory)
// for high-throughput multi-hundred-epoch server benchmarks.
func (r *Replica) SetBenchmarkMode(enabled bool) {
	r.mu.Lock()
	r.benchmarkMode = enabled
	r.mu.Unlock()
}

// FeedBenchmarkBatch enqueues a batch of pre-allocated transactions directly into the replica's local RequestQueue.
func (r *Replica) FeedBenchmarkBatch(batch [][]byte) {
	if r == nil || r.queue == nil {
		return
	}
	r.queue.AppendBatchOwned(batch)
}

// QueueLen returns the current number of buffered transactions in RequestQueue.
func (r *Replica) QueueLen() int {
	if r == nil || r.queue == nil {
		return 0
	}
	return r.queue.Len()
}

// CommittedEpochs returns the number of non-empty consensus epochs committed so far.
func (r *Replica) CommittedEpochs() int {
	return int(r.committedEpochs.Load())
}

// HasEpochState reports whether internal maps retain per-epoch tracking for epoch ep (used by GC tests).
func (r *Replica) HasEpochState(ep int) bool {
	r.mu.Lock()
	_, hasRBC := r.deliveredRBC[ep]
	_, hasOut := r.outcomes[ep]
	r.mu.Unlock()
	return hasRBC || hasOut
}

// --- communication.ReplicaHandler implementation ---

func (r *Replica) HandleClientRequest(isBatch bool, payload []byte) {
	if isBatch {
		reqs, err := message.DeserializeBatch(payload)
		if err != nil {
			r.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Replica %d] failed to deserialize client batch: %v", r.id, err))
			return
		}
		r.queue.AppendBatch(reqs)
		return
	}
	r.queue.Append(payload)
}

func (r *Replica) HandleRBCMsg(raw []byte) {
	if r.consensusType == SQ {
		r.handleSQRBCMsg(raw)
		return
	}
	if r.consensusType == RetiBFTFast {
		if r.fastCTRA != nil {
			r.fastCTRA.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == RetiBFTOpt {
		if r.optCTRA != nil {
			r.optCTRA.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == RetiBFT {
		if r.ctRA != nil {
			r.ctRA.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == JUMBO {
		if r.apdb != nil {
			r.apdb.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == Dumbo {
		if r.tpke != nil {
			r.tpke.HandleMsg(raw)
		}
		if r.prbc != nil {
			r.prbc.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == SDumbo {
		if r.tpke != nil {
			r.tpke.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == FINNG {
		if r.avwbrbc != nil {
			r.avwbrbc.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == ProtoConst {
		if r.wrbc != nil {
			r.wrbc.HandleMsg(raw)
		}
		return
	}
}

func (r *Replica) HandleECRBCMsg(raw []byte) {
	if r.consensusType == Mysticeti {
		if r.mysticeti != nil {
			r.mysticeti.HandleDataMsg(raw)
		}
		return
	}
	if r.consensusType == SQ {
		r.handleSQECRBCMsg(raw)
		return
	}
	if r.consensusType == RetiBFTFast {
		if r.fastAPID != nil {
			r.fastAPID.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == RetiBFTOpt {
		if r.lazyOptAPID != nil {
			r.lazyOptAPID.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == RetiBFT {
		if r.optAPID != nil {
			r.optAPID.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == DumboNG || r.consensusType == JUMBO {
		if r.qcbc != nil {
			r.qcbc.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == SDumbo {
		if r.sdumboPB != nil {
			r.sdumboPB.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == FINNG {
		if r.wbrbc != nil {
			r.wbrbc.HandleMsg(raw)
		}
		return
	}
	if (r.consensusType == ProtoConst || r.consensusType == Dumbo) && r.broadcaster != nil {
		r.broadcaster.HandleMsg(raw)
	}
}

func (r *Replica) HandleMVBAMsg(raw []byte) {
	if r.consensusType == Mysticeti {
		if r.mysticeti != nil {
			r.mysticeti.HandleCtrlMsg(raw)
		}
		return
	}
	if r.consensusType == SQ {
		if r.mba != nil {
			r.mba.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == RetiBFTFast {
		r.handleRetiBFTFastMVBAMsg(raw)
		return
	}
	if r.consensusType == RetiBFTOpt {
		r.handleRetiBFTOptMVBAMsg(raw)
		return
	}
	if r.consensusType == RetiBFT {
		r.handleRetiBFTMVBAMsg(raw)
		return
	}
	if r.consensusType == SDumbo || r.consensusType == DumboNG || r.consensusType == JUMBO {
		if r.smvba != nil {
			r.smvba.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == Dumbo {
		if r.ckps != nil {
			r.ckps.HandleMsg(raw)
		}
		return
	}
	if r.consensusType == FINNG {
		if r.finmvbaq != nil {
			r.finmvbaq.HandleMsg(raw)
		}
		return
	}
	if r.mvba != nil {
		r.mvba.HandleDistributeMsg(raw)
	}
}

func (r *Replica) HandleABAMsg(raw []byte) {
	if r.consensusType == Dumbo {
		if r.hbbftABA != nil {
			r.hbbftABA.HandleABAMsg(raw)
		}
		return
	}
	if r.aba != nil {
		r.aba.HandleABAMsg(raw)
	}
}

func (r *Replica) HandlePRFMsg(raw []byte) {
	if r.coin != nil {
		r.coin.HandleCoinMsg(raw)
	}
	if r.highCoin != nil {
		r.highCoin.HandleCoinMsg(raw)
	}
}
