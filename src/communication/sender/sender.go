package sender

import (
	"context"
	"fmt"
	"bftlib/src/communication"
	"bftlib/src/config"
	"bftlib/src/cryptolib"
	"bftlib/src/logging"
	"bftlib/src/message"
	pb "bftlib/src/proto/proto/communication"
	"bftlib/src/utils"
	"time"
)

// GRPCTransport implements communication.Transport over gRPC connections.
type GRPCTransport struct {
	cfg     *config.Config
	crypto  *cryptolib.Crypto
	log     *logging.Logger
	pool    *communication.ClientPool
	timeout time.Duration
}

func NewGRPCTransport(cfg *config.Config, crypto *cryptolib.Crypto, log *logging.Logger) *GRPCTransport {
	timeoutMs := cfg.BroadcastTimer
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	return &GRPCTransport{
		cfg:     cfg,
		crypto:  crypto,
		log:     log,
		pool:    communication.NewClientPool(),
		timeout: time.Duration(timeoutMs) * time.Millisecond,
	}
}

func isControlProtocol(proto message.ProtocolType) bool {
	return proto == message.ABA || proto == message.MVBA
}

func (t *GRPCTransport) sendRPC(nid string, isControl bool, invoke func(ctx context.Context, client pb.SendClient) error) {
	address := t.cfg.Address(nid)
	if address == "" {
		return
	}
	client, err := t.pool.GetClientForLane(address, isControl)
	if err != nil {
		t.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Sender Error] failed to connect to node %s (%s): %v", nid, address, err))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
	defer cancel()
	if err := invoke(ctx, client); err != nil {
		t.log.Print(t.cfg.Verbose, logging.ErrorLog, fmt.Sprintf("[Sender Error] RPC to node %s failed: %v", nid, err))
	}
}

func (t *GRPCTransport) dispatchSigned(nid string, proto message.ProtocolType, raw []byte) {
	go t.sendSignedSync(nid, proto, raw)
}

func (t *GRPCTransport) Broadcast(proto message.ProtocolType, innerMsg []byte) {
	// innerMsg is a newly serialized read-only buffer; share it directly across per-peer MAC goroutines without copying.
	for _, nid := range t.cfg.NodeIDs {
		dest, err := utils.StringToInt64(nid)
		if err != nil {
			continue
		}
		targetNID := nid
		targetDest := dest
		go func() {
			raw, err := message.WrapWithMAC(t.crypto, targetDest, innerMsg)
			if err != nil {
				t.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Sender Error] MAC generation failed for dest %d: %v", targetDest, err))
				return
			}
			t.sendSignedSync(targetNID, proto, raw)
		}()
	}
}

func (t *GRPCTransport) sendSignedSync(nid string, proto message.ProtocolType, raw []byte) {
	req := &pb.RawMessage{Msg: raw}
	t.sendRPC(nid, isControlProtocol(proto), func(ctx context.Context, c pb.SendClient) error {
		var err error
		switch proto {
		case message.RBC:
			_, err = c.RBCSendByteMsg(ctx, req)
		case message.ECRBC:
			_, err = c.ECRBCSendByteMsg(ctx, req)
		case message.ABA:
			_, err = c.ABASendByteMsg(ctx, req)
		case message.MVBA:
			_, err = c.MVBASendByteMsg(ctx, req)
		default:
			err = fmt.Errorf("unsupported protocol type %v", proto)
		}
		return err
	})
}

func (t *GRPCTransport) SendTo(dest int64, proto message.ProtocolType, innerMsg []byte) {
	nid := utils.Int64ToString(dest)
	if t.cfg.Address(nid) == "" {
		return
	}
	raw, err := message.WrapWithMAC(t.crypto, dest, innerMsg)
	if err != nil {
		t.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Sender Error] MAC generation failed for dest %d: %v", dest, err))
		return
	}
	t.dispatchSigned(nid, proto, raw)
}

func (t *GRPCTransport) Scatter(proto message.ProtocolType, perNodeInnerMsgs [][]byte) {
	for idx, nid := range t.cfg.NodeIDs {
		if idx >= len(perNodeInnerMsgs) {
			break
		}
		dest, err := utils.StringToInt64(nid)
		if err != nil {
			continue
		}
		targetNID := nid
		targetDest := dest
		slotMsg := perNodeInnerMsgs[idx]
		go func() {
			raw, err := message.WrapWithMAC(t.crypto, targetDest, slotMsg)
			if err != nil {
				t.log.Print(true, logging.ErrorLog, fmt.Sprintf("[Sender Error] MAC generation failed for dest %d: %v", targetDest, err))
				return
			}
			t.sendSignedSync(targetNID, proto, raw)
		}()
	}
}

func (t *GRPCTransport) BroadcastCoin(coinMsg []byte) {
	req := &pb.RawMessage{Msg: coinMsg}
	for _, nid := range t.cfg.NodeIDs {
		target := nid
		go t.sendRPC(target, true, func(ctx context.Context, c pb.SendClient) error {
			_, err := c.PRFSendByteMsg(ctx, req)
			return err
		})
	}
}

// WarmupPeers dials and pre-warms all replica gRPC connections in parallel.
func (t *GRPCTransport) WarmupPeers(ctx context.Context) {
	if t == nil || t.pool == nil || t.cfg == nil {
		return
	}
	addrs := make([]string, 0, len(t.cfg.NodeIDs))
	for _, nid := range t.cfg.NodeIDs {
		if a := t.cfg.Address(nid); a != "" {
			addrs = append(addrs, a)
		}
	}
	t.pool.Warmup(ctx, addrs)
}

func (t *GRPCTransport) Close() {
	t.pool.Close()
}
