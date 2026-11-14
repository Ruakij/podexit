// SPDX-License-Identifier: GPL-3.0-only

package control

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/api"
)

// ErrClosed is returned by SetListen and Run once the server has been shut down
// or started a second time.
var ErrClosed = errors.New("control server closed")

// ServerConfig configures a Server.
type ServerConfig struct {
	// InstanceID and GatewayVersion fill the reply to a hello of a protocol version
	// below api.MinProtocolVersion, which the handler never sees. InstanceID is
	// required.
	InstanceID     string
	GatewayVersion string
	// Rate is the refill rate per source in requests per second and Burst the
	// bucket size. MaxSources bounds the number of sources tracked. Zero takes
	// the defaults.
	Rate       float64
	Burst      int
	MaxSources int

	// now is a test hook.
	now func() time.Time
}

// Server is the UDP control server.
type Server struct {
	cfg     ServerConfig
	handler Handler
	limit   *limiter

	received, malformed, limited, answered, unanswered atomic.Uint64

	mu      sync.Mutex
	conns   map[netip.AddrPort]*net.UDPConn
	running bool
	closed  bool
	wg      sync.WaitGroup
}

// NewServer returns a server that listens on nothing yet. Call SetListen, then
// Run.
func NewServer(cfg ServerConfig, h Handler) (*Server, error) {
	if h == nil {
		return nil, errors.New("control server needs a handler")
	}
	if cfg.InstanceID == "" {
		return nil, errors.New("control server needs an instance ID")
	}
	if cfg.Rate <= 0 {
		cfg.Rate = DefaultRate
	}
	if cfg.Burst <= 0 {
		cfg.Burst = DefaultBurst
	}
	if cfg.MaxSources <= 0 {
		cfg.MaxSources = DefaultMaxSources
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	return &Server{
		cfg:     cfg,
		handler: h,
		limit:   newLimiter(cfg.Rate, cfg.Burst, cfg.MaxSources, cfg.now),
		conns:   make(map[netip.AddrPort]*net.UDPConn),
	}, nil
}

// SetListen makes the set of listen addresses exactly addrs: it opens the
// missing sockets and closes the ones no longer wanted. It can run before and
// during Run, so the gateway can add the tunnel addresses once the tunnel
// devices exist. Addresses that fail to open do not stop the others, the error
// lists them and a later call retries.
func (s *Server) SetListen(addrs []netip.AddrPort) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	want := make(map[netip.AddrPort]bool, len(addrs))
	for _, ap := range addrs {
		want[ap] = true
	}
	for ap, c := range s.conns {
		if !want[ap] {
			_ = c.Close()
			delete(s.conns, ap)
		}
	}
	var errs []error
	for _, ap := range addrs {
		if _, ok := s.conns[ap]; ok {
			continue
		}
		network := "udp4"
		if ap.Addr().Is6() {
			network = "udp6"
		}
		c, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(ap))
		if err != nil {
			errs = append(errs, fmt.Errorf("listen on %s: %w", ap, err))
			continue
		}
		s.conns[ap] = c
		if s.running {
			s.serve(c)
		}
	}
	return errors.Join(errs...)
}

// Addrs returns the bound addresses with the ports the kernel assigned.
func (s *Server) Addrs() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]netip.AddrPort, 0, len(s.conns))
	for _, c := range s.conns {
		out = append(out, c.LocalAddr().(*net.UDPAddr).AddrPort())
	}
	return out
}

// Run serves until ctx ends, then closes every socket and waits for the read
// loops. It returns nil on shutdown. A server runs once.
func (s *Server) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.running || s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	s.running = true
	for _, c := range s.conns {
		s.serve(c)
	}
	s.mu.Unlock()

	<-ctx.Done()

	s.mu.Lock()
	s.closed = true
	for ap, c := range s.conns {
		_ = c.Close()
		delete(s.conns, ap)
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

// Stats returns a snapshot of the counters.
func (s *Server) Stats() Stats {
	return Stats{
		Received:    s.received.Load(),
		Malformed:   s.malformed.Load(),
		RateLimited: s.limited.Load(),
		Answered:    s.answered.Load(),
		Unanswered:  s.unanswered.Load(),
	}
}

// serve starts the read loop of c. The caller holds s.mu.
func (s *Server) serve(c *net.UDPConn) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.readLoop(c)
	}()
}

func (s *Server) readLoop(c *net.UDPConn) {
	// One byte more than the limit tells an oversized datagram from one of exactly
	// the limit.
	buf := make([]byte, api.MaxDatagram+1)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			klog.V(2).InfoS("Control socket read failed", "local", c.LocalAddr(), "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		s.received.Add(1)
		s.handle(c, buf[:n], from)
	}
}

func (s *Server) handle(c *net.UDPConn, data []byte, from netip.AddrPort) {
	src := from.Addr().Unmap().WithZone("")
	if !src.IsValid() || src.IsUnspecified() || src.IsMulticast() || from.Port() == 0 || len(data) > api.MaxDatagram {
		s.drop("invalid source or size", from, nil)
		return
	}
	if !s.limit.allow(src) {
		s.limited.Add(1)
		klog.V(4).InfoS("Control request rate limited", "src", src)
		return
	}

	hdr, err := api.ParseHeader(data)
	if err != nil {
		s.drop("malformed", from, err)
		return
	}
	if hdr.Type == api.TypeHello && hdr.Version < api.MinProtocolVersion {
		s.reply(c, from, &api.HelloReply{
			Status:         api.StatusStale,
			Message:        fmt.Sprintf("protocol version %d is below the minimum %d, the pod needs a new sidecar", hdr.Version, api.MinProtocolVersion),
			GatewayVersion: s.cfg.GatewayVersion,
			InstanceID:     s.cfg.InstanceID,
		})
		return
	}
	msg, err := api.Unmarshal(data)
	if err != nil {
		s.drop("malformed", from, err)
		return
	}
	switch m := msg.(type) {
	case *api.Hello:
		if r := s.handler.HandleHello(src, m); r != nil {
			s.reply(c, from, r)
			return
		}
	case *api.Echo:
		if r := s.handler.HandleEcho(src, m); r != nil {
			rc := *r
			rc.Seq = m.Seq
			s.reply(c, from, &rc)
			return
		}
	default:
		s.drop("not a request", from, fmt.Errorf("message type %s", msg.MessageType()))
		return
	}
	s.unanswered.Add(1)
}

func (s *Server) drop(why string, from netip.AddrPort, err error) {
	s.malformed.Add(1)
	klog.V(4).InfoS("Control datagram dropped", "reason", why, "src", from, "err", err)
}

// reply writes m to the source of the request only.
func (s *Server) reply(c *net.UDPConn, to netip.AddrPort, m api.Message) {
	b, err := api.Marshal(m)
	if err != nil {
		s.unanswered.Add(1)
		klog.V(2).InfoS("Control reply not sent", "dst", to, "err", err)
		return
	}
	if _, err := c.WriteToUDPAddrPort(b, to); err != nil {
		s.unanswered.Add(1)
		klog.V(2).InfoS("Control reply write failed", "dst", to, "err", err)
		return
	}
	s.answered.Add(1)
}
