package receiver

import (
	"context"
	"fmt"
	"google.golang.org/grpc"
	"log"
	"net"
	"bftlib/src/communication"
	"bftlib/src/config"
	"bftlib/src/logging"
	pb "bftlib/src/proto/proto/communication"
	"sync"
)

type mainRPCServer struct {
	pb.UnimplementedSendServer
	handler communication.ReplicaHandler
}

type requestOnlyRPCServer struct {
	pb.UnimplementedSendServer
	handler communication.ReplicaHandler
}

func handleClientReq(h communication.ReplicaHandler, in *pb.Request) (*pb.RawMessage, error) {
	if in.GetType() == pb.MessageType_WRITE_BATCH {
		h.HandleClientRequest(true, in.GetRequest())
		return &pb.RawMessage{Msg: []byte("batch rep")}, nil
	}
	h.HandleClientRequest(false, in.GetRequest())
	return &pb.RawMessage{Msg: []byte("rep")}, nil
}

func (s *mainRPCServer) SendRequest(ctx context.Context, in *pb.Request) (*pb.RawMessage, error) {
	return handleClientReq(s.handler, in)
}

func (s *requestOnlyRPCServer) SendRequest(ctx context.Context, in *pb.Request) (*pb.RawMessage, error) {
	return handleClientReq(s.handler, in)
}

func (s *mainRPCServer) RBCSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go s.handler.HandleRBCMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *mainRPCServer) ECRBCSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go s.handler.HandleECRBCMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *mainRPCServer) MVBASendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go s.handler.HandleMVBAMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *mainRPCServer) ABASendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go s.handler.HandleABAMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

func (s *mainRPCServer) PRFSendByteMsg(ctx context.Context, in *pb.RawMessage) (*pb.Empty, error) {
	go s.handler.HandlePRFMsg(in.GetMsg())
	return &pb.Empty{}, nil
}

// Server hosts gRPC endpoints for a single replica.
type Server struct {
	cfg        *config.Config
	replicaID  string
	handler    communication.ReplicaHandler
	logger     *logging.Logger
	grpcMain   *grpc.Server
	grpcClient *grpc.Server
	lisMain    net.Listener
	lisClient  net.Listener
}

func NewServer(cfg *config.Config, replicaID string, handler communication.ReplicaHandler, logger *logging.Logger) *Server {
	return &Server{
		cfg:       cfg,
		replicaID: replicaID,
		handler:   handler,
		logger:    logger,
	}
}

func (s *Server) bindPort(port string, splitOnly bool) error {
	lis, err := net.Listen("tcp", port)
	if err != nil {
		s.logger.Print(true, logging.ErrorLog, fmt.Sprintf("[Receiver Error] failed to listen on %s: %v", port, err))
		return err
	}
	s.logger.Print(s.cfg.Verbose, logging.NormalLog, fmt.Sprintf("[Receiver] listening on port %s", port))
	log.Printf("ready to listen to port %s", port)

	gs := grpc.NewServer(
		grpc.MaxRecvMsgSize(communication.MaxGRPCMsgSize),
		grpc.MaxSendMsgSize(communication.MaxGRPCMsgSize),
		grpc.InitialWindowSize(communication.GRPCInitialWindowSize),
		grpc.InitialConnWindowSize(communication.GRPCInitialConnWindowSize),
		grpc.MaxConcurrentStreams(communication.GRPCMaxConcurrentStreams),
	)
	if splitOnly {
		s.grpcClient = gs
		s.lisClient = lis
		pb.RegisterSendServer(gs, &requestOnlyRPCServer{handler: s.handler})
	} else {
		s.grpcMain = gs
		s.lisMain = lis
		pb.RegisterSendServer(gs, &mainRPCServer{handler: s.handler})
	}
	return nil
}

// Listen binds the configured TCP port(s) before consensus loops start sending peer traffic.
func (s *Server) Listen() error {
	if s.lisMain != nil {
		return nil
	}
	if s.cfg.SplitPorts {
		if err := s.bindPort(s.cfg.SplitListenPort(s.replicaID), true); err != nil {
			return err
		}
	}
	if err := s.bindPort(s.cfg.ListenPort(s.replicaID), false); err != nil {
		if s.lisClient != nil {
			_ = s.lisClient.Close()
		}
		return err
	}
	return nil
}

func (s *Server) Serve() error {
	if err := s.Listen(); err != nil {
		return err
	}
	var wg sync.WaitGroup
	if s.grpcClient != nil && s.lisClient != nil {
		wg.Add(1)
		go func(gs *grpc.Server, lis net.Listener, port string) {
			defer wg.Done()
			if err := gs.Serve(lis); err != nil {
				s.logger.Print(true, logging.ErrorLog, fmt.Sprintf("[Receiver Error] gRPC serve error on %s: %v", port, err))
			}
		}(s.grpcClient, s.lisClient, s.cfg.SplitListenPort(s.replicaID))
	}
	if s.grpcMain != nil && s.lisMain != nil {
		wg.Add(1)
		go func(gs *grpc.Server, lis net.Listener, port string) {
			defer wg.Done()
			if err := gs.Serve(lis); err != nil {
				s.logger.Print(true, logging.ErrorLog, fmt.Sprintf("[Receiver Error] gRPC serve error on %s: %v", port, err))
			}
		}(s.grpcMain, s.lisMain, s.cfg.ListenPort(s.replicaID))
	}
	wg.Wait()
	return nil
}

func (s *Server) Stop() {
	if s.grpcClient != nil {
		s.grpcClient.GracefulStop()
	}
	if s.grpcMain != nil {
		s.grpcMain.GracefulStop()
	}
}
