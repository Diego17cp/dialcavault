package http

import (
	"context"
	"errors"
	"net"
	nethttp "net/http"
	"time"
)

type Server struct {
	server *nethttp.Server
}

func NewServer(addr string, handler nethttp.Handler) *Server {
	return &Server{
		server: &nethttp.Server{
			Addr:              addr,
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
		},
	}
}

func (s *Server) ListenAndServe() error {
	listener, err := net.Listen("tcp", s.server.Addr)
	if err != nil {
		return err
	}

	err = s.server.Serve(listener)
	if errors.Is(err, nethttp.ErrServerClosed) {
		return nil
	}

	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}
