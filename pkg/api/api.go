// Package api exposes an optional local REST status API: machine-readable
// JSON for monitoring. It binds to loopback by default and only ever reads.
package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"time"
)

// StatusProvider supplies live daemon state.
type StatusProvider interface {
	StatusJSON() (any, error)
	PeersJSON() (any, error)
}

// Server is the REST API.
type Server struct {
	Prov StatusProvider
	ln   net.Listener
	srv  *http.Server
}

// New builds the server bound to addr.
func New(addr string, prov StatusProvider) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{Prov: prov, ln: ln, srv: &http.Server{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/peers", s.handlePeers)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	s.srv.Handler = mux
	return s, nil
}

// Serve runs until ctx is done.
func (s *Server) Serve(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() { errCh <- s.srv.Serve(s.ln) }()
	select {
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.srv.Shutdown(shCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	v, err := s.Prov.StatusJSON()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, v)
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	v, err := s.Prov.PeersJSON()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, v)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
