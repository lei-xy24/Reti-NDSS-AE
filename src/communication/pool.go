package communication

import (
	"context"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"net"
	pb "bftlib/src/proto/proto/communication"
	"sync"
	"time"
)

const (
	MaxGRPCMsgSize            = 256 * 1024 * 1024 // 256 MiB
	GRPCInitialWindowSize     = 4 * 1024 * 1024   // 4 MiB per HTTP/2 stream (prevents 64 KiB BDP bottleneck at n>=31 / WAN)
	GRPCInitialConnWindowSize = 16 * 1024 * 1024  // 16 MiB per HTTP/2 connection
	GRPCMaxConcurrentStreams  = 4096
)

type peerEntry struct {
	conn   *grpc.ClientConn
	client pb.SendClient
}

// ClientPool manages dual separated TCP/HTTP2 gRPC connections per target address:
// - Data lane: bulk payload protocols (RBC / ECRBC)
// - Control lane: latency-sensitive small control messages (ABA / MVBA / PRF)
// Separating the two lanes prevents multi-megabyte data frames from Head-of-Line blocking control votes.
type ClientPool struct {
	mu        sync.RWMutex
	dataPeers map[string]*peerEntry
	ctrlPeers map[string]*peerEntry
}

func NewClientPool() *ClientPool {
	return &ClientPool{
		dataPeers: make(map[string]*peerEntry),
		ctrlPeers: make(map[string]*peerEntry),
	}
}

func dialPeerConn(address string) (*peerEntry, error) {
	conn, err := grpc.Dial(
		address,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithInitialWindowSize(GRPCInitialWindowSize),
		grpc.WithInitialConnWindowSize(GRPCInitialConnWindowSize),
		grpc.WithDefaultCallOptions(
			grpc.WaitForReady(true),
			grpc.MaxCallRecvMsgSize(MaxGRPCMsgSize),
			grpc.MaxCallSendMsgSize(MaxGRPCMsgSize),
		),
	)
	if err != nil {
		return nil, err
	}
	return &peerEntry{
		conn:   conn,
		client: pb.NewSendClient(conn),
	}, nil
}

func (p *ClientPool) getEntry(address string, isControl bool) (*peerEntry, error) {
	if address == "" {
		return nil, fmt.Errorf("empty peer address")
	}
	p.mu.RLock()
	table := p.dataPeers
	if isControl {
		table = p.ctrlPeers
	}
	entry, ok := table[address]
	p.mu.RUnlock()
	if ok && entry != nil {
		return entry, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	table = p.dataPeers
	if isControl {
		table = p.ctrlPeers
	}
	if entry, ok = table[address]; ok && entry != nil {
		return entry, nil
	}
	entry, err := dialPeerConn(address)
	if err != nil {
		return nil, err
	}
	table[address] = entry
	return entry, nil
}

func (p *ClientPool) GetClient(address string) (pb.SendClient, error) {
	return p.GetClientForLane(address, false)
}

func (p *ClientPool) GetClientForLane(address string, isControl bool) (pb.SendClient, error) {
	entry, err := p.getEntry(address, isControl)
	if err != nil {
		return nil, err
	}
	return entry.client, nil
}

// Warmup waits for each peer's TCP port to accept connections (preventing initial connection-refused
// gRPC backoff) and then pre-establishes HTTP/2 Ready state on both Data and Control lanes in parallel.
func (p *ClientPool) Warmup(ctx context.Context, addresses []string) {
	var wg sync.WaitGroup
	for _, addr := range addresses {
		address := addr
		if address == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				tc, err := net.DialTimeout("tcp", address, 1500*time.Millisecond)
				if err == nil {
					_ = tc.Close()
					break
				}
				select {
				case <-time.After(150 * time.Millisecond):
				case <-ctx.Done():
					return
				}
			}
			for _, ctrl := range []bool{false, true} {
				entry, err := p.getEntry(address, ctrl)
				if err != nil || entry == nil || entry.conn == nil {
					continue
				}
				entry.conn.Connect()
				for {
					st := entry.conn.GetState()
					if st == connectivity.Ready {
						break
					}
					if !entry.conn.WaitForStateChange(ctx, st) {
						break
					}
				}
			}
		}()
	}
	wg.Wait()
}

func (p *ClientPool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for addr, entry := range p.dataPeers {
		if entry != nil && entry.conn != nil {
			_ = entry.conn.Close()
		}
		delete(p.dataPeers, addr)
	}
	for addr, entry := range p.ctrlPeers {
		if entry != nil && entry.conn != nil {
			_ = entry.conn.Close()
		}
		delete(p.ctrlPeers, addr)
	}
}
