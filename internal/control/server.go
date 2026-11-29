// SPDX-License-Identifier: GPL-3.0-only

package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"k8s.io/klog/v2"
)

// Limits of the HTTP server. A request is a GET without body, so the limits are
// tight: a scanner on the port gets nothing it can hold on to.
const (
	readHeaderTimeout = 2 * time.Second
	readTimeout       = 5 * time.Second
	writeTimeout      = 5 * time.Second
	idleTimeout       = 30 * time.Second
	maxHeaderBytes    = 4 << 10
	// maxConns bounds the connections served at once. A client and the controller
	// hold one for a few milliseconds every few seconds, so the limit is far above
	// the honest load and a flood cannot exhaust the process.
	maxConns = 256
	// maxConnsPerIP bounds the connections of one remote address, so a single routed
	// pod cannot fill the global cap. Honest readers hold one at a time.
	maxConnsPerIP = 8
)

// Provider returns the current config, ok is false while the gateway does not know
// its pod IPs yet.
type Provider func() (cfg Config, ok bool)

// Server serves PathConfig.
type Server struct {
	provide Provider
	srv     *http.Server
}

// NewServer returns a server that answers with what provide returns.
func NewServer(provide Provider) *Server {
	s := &Server{provide: provide}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathConfig, s.serveConfig)
	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		// A scanner on the port would otherwise fill the log.
		ErrorLog:  log.New(io.Discard, "", 0),
		Protocols: new(http.Protocols),
	}
	s.srv.Protocols.SetHTTP1(true)
	// One request per connection: an idle connection holds a slot of the cap.
	s.srv.SetKeepAlivesEnabled(false)
	return s
}

// Listen opens the listener on address, a host and port. It serves at most maxConns
// connections at once, and at most maxConnsPerIP of one remote address.
func Listen(address string) (net.Listener, error) {
	ln, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return limitListener(ln, maxConns, maxConnsPerIP), nil
}

// limitListener accepts a connection only while fewer than n are open, so the
// kernel backlog holds the rest. A connection from a remote address that already
// holds perIP of them is closed at once.
func limitListener(ln net.Listener, n, perIP int) net.Listener {
	return &limited{Listener: ln, sem: make(chan struct{}, n), perIP: perIP, open: map[netip.Addr]int{}, done: make(chan struct{})}
}

type limited struct {
	net.Listener
	sem   chan struct{}
	perIP int
	done  chan struct{}
	once  sync.Once

	mu   sync.Mutex
	open map[netip.Addr]int
}

func (l *limited) Accept() (net.Conn, error) {
	for {
		select {
		case l.sem <- struct{}{}:
		case <-l.done:
			return nil, net.ErrClosed
		}
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.sem
			return nil, err
		}
		ip := remoteIP(c)
		if !l.take(ip) {
			_ = c.Close()
			<-l.sem
			continue
		}
		return &limitedConn{Conn: c, release: func() {
			l.drop(ip)
			<-l.sem
		}}, nil
	}
}

// remoteIP is the unmapped IP of the peer, or the zero Addr if it has none.
func remoteIP(c net.Conn) netip.Addr {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (l *limited) take(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[ip] >= l.perIP {
		return false
	}
	l.open[ip]++
	return true
}

func (l *limited) drop(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[ip]--; l.open[ip] <= 0 {
		delete(l.open, ip)
	}
}

func (l *limited) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// Serve serves on ln until ctx ends, then closes the listener and its connections.
// It returns nil on shutdown.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	errc := make(chan error, 1)
	go func() { errc <- s.srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		_ = s.srv.Close()
		if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (s *Server) serveConfig(w http.ResponseWriter, r *http.Request) {
	// The endpoint takes no body. A request that sends one is not from a client.
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "no body expected", http.StatusBadRequest)
		return
	}
	cfg, ok := s.provide()
	if !ok {
		http.Error(w, "the gateway has no config yet", http.StatusServiceUnavailable)
		return
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		klog.ErrorS(err, "encode the config")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(append(b, '\n'))
}
