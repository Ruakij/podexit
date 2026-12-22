// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"k8s.io/klog/v2"
)

// healthServer answers the kubelet probes on plain HTTP. The nft input chain opens
// its port to every source.
type healthServer struct {
	ready func() bool
	ln    net.Listener
}

// newHealthServer listens on addr. The caller runs it, so the socket belongs to the
// network namespace of the calling thread.
func newHealthServer(addr string, ready func() bool) (*healthServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &healthServer{ready: ready, ln: ln}, nil
}

// run serves until ctx ends.
func (h *healthServer) run(ctx context.Context) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !h.ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	// Every source reaches this port, so no connection stays open to use up the file
	// descriptors of the gateway.
	srv := &http.Server{Handler: mux, ReadTimeout: 5 * time.Second}
	srv.SetKeepAlivesEnabled(false)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.Serve(h.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		klog.ErrorS(err, "health server stopped")
	}
}
