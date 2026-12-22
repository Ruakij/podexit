// SPDX-License-Identifier: GPL-3.0-only

// Package dns is the DNS forwarder of the gateway. It splits queries by name:
// the local domains and the reverse names of the pod and service CIDRs go to the
// kube-dns servers, everything else to the upstream resolver. It answers the names of the routed pods and the reverse names of the
// tunnel prefixes itself and never forwards a name inside those zones, so tunnel
// names do not leak. There is no cache.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
)

const (
	// DefaultTimeout is the time one upstream server gets per query.
	DefaultTimeout = 2 * time.Second

	// ednsSize is the UDP payload size announced in own answers, the size that
	// avoids fragmentation.
	ednsSize = 1232
	// minUDPSize is the response limit of a UDP client without EDNS0.
	minUDPSize = 512

	shutdownTimeout = 2 * time.Second
)

// Config configures a Server.
type Config struct {
	// Addr is the addressing scheme, it names the tunnel prefixes of the reverse
	// zones and the gateway addresses.
	Addr addr.Config
	// Directory resolves the pod names. Required.
	Directory Directory
	// Zone is the zone of the pod names, "podexit.internal" by default.
	Zone string
	// LocalDomains go to Kubernetes. Nil means "cluster.local", an empty slice none.
	LocalDomains []string
	// Kubernetes are the kube-dns servers of both families, tried in order. Port 0
	// means 53. Required if LocalDomains is not empty.
	Kubernetes []netip.AddrPort
	// KubernetesReverse are the pod and service CIDRs whose reverse names go to
	// Kubernetes. Reverse names of the tunnel prefixes are still answered here.
	// Required: Kubernetes, if not empty.
	KubernetesReverse []netip.Prefix
	// Upstream resolves all other names. Port 0 means 53. Required.
	Upstream netip.AddrPort
	// UpstreamDevice binds the upstream sockets to this interface, so a query fails while
	// the interface is down instead of leaving over another one. Empty leaves them
	// unbound. The queries to Kubernetes and to a loopback upstream are never bound.
	UpstreamDevice string
	// Timeout is the time one server gets per query, DefaultTimeout if zero.
	Timeout time.Duration
}

// Server serves DNS on a replaceable set of addresses, each on UDP and TCP.
type Server struct {
	h   *handler
	ctx context.Context

	mu        sync.Mutex
	listeners map[netip.AddrPort]*listener
	closed    bool
	stopped   chan struct{}
}

// New checks cfg and returns a Server without listeners. The Server stops with
// ctx: it closes all listeners and Wait returns.
func New(ctx context.Context, cfg Config) (*Server, error) {
	h, err := newHandler(ctx, cfg)
	if err != nil {
		return nil, err
	}
	s := &Server{h: h, ctx: ctx, listeners: map[netip.AddrPort]*listener{}, stopped: make(chan struct{})}
	go func() {
		<-ctx.Done()
		s.mu.Lock()
		s.closed = true
		for k, l := range s.listeners {
			l.stop(ctx)
			delete(s.listeners, k)
		}
		s.mu.Unlock()
		close(s.stopped)
	}()
	return s, nil
}

// Wait blocks until the context of New is done and all listeners are closed.
func (s *Server) Wait() { <-s.stopped }

// SetListeners makes addrs the set of listen addresses. It closes the listeners
// that are not in addrs and opens the missing ones, so a call with an unchanged
// set only retries listeners that failed to open before. A port of 0 picks a free
// port, see Addrs. It returns the errors of the listeners that failed to open and
// keeps the others.
func (s *Server) SetListeners(addrs []netip.AddrPort) error {
	want := make(map[netip.AddrPort]bool, len(addrs))
	for _, a := range addrs {
		want[a] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("dns server is stopped")
	}
	for k, l := range s.listeners {
		if !want[k] {
			l.stop(s.ctx)
			delete(s.listeners, k)
		}
	}
	var errs []error
	for _, a := range addrs {
		if s.listeners[a] != nil {
			continue
		}
		l, err := s.open(a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.listeners[a] = l
	}
	return errors.Join(errs...)
}

// Addrs returns the bound addresses of the listeners in ascending order.
func (s *Server) Addrs() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]netip.AddrPort, 0, len(s.listeners))
	for _, l := range s.listeners {
		out = append(out, l.addr)
	}
	slices.SortFunc(out, netip.AddrPort.Compare)
	return out
}

// listener is one address on UDP and TCP.
type listener struct {
	addr netip.AddrPort
	udp  *serving
	tcp  *serving
}

func (s *Server) open(a netip.AddrPort) (*listener, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(s.ctx, "udp", a.String())
	if err != nil {
		return nil, fmt.Errorf("listen udp %s: %w", a, err)
	}
	bound := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	ln, err := lc.Listen(s.ctx, "tcp", bound.String())
	if err != nil {
		_ = pc.Close()
		return nil, fmt.Errorf("listen tcp %s: %w", bound, err)
	}
	klog.V(2).InfoS("dns listening", "addr", bound)
	return &listener{
		addr: bound,
		udp:  serve(&dns.Server{PacketConn: pc, Handler: s.h}, bound, "udp"),
		tcp:  serve(&dns.Server{Listener: ln, Handler: s.h}, bound, "tcp"),
	}, nil
}

func (l *listener) stop(ctx context.Context) {
	l.udp.stop(ctx)
	l.tcp.stop(ctx)
	klog.V(2).InfoS("dns stopped listening", "addr", l.addr)
}

// serving is a running dns.Server.
type serving struct {
	srv     *dns.Server
	started chan struct{}
	done    chan struct{}
}

func serve(srv *dns.Server, a netip.AddrPort, network string) *serving {
	s := &serving{srv: srv, started: make(chan struct{}), done: make(chan struct{})}
	srv.NotifyStartedFunc = func() { close(s.started) }
	go func() {
		defer close(s.done)
		if err := srv.ActivateAndServe(); err != nil {
			klog.ErrorS(err, "dns server failed", "addr", a, "network", network)
		}
	}()
	return s
}

func (s *serving) stop(ctx context.Context) {
	select {
	case <-s.started:
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()
		_ = s.srv.ShutdownContext(ctx)
	case <-s.done:
	}
	<-s.done
}

// handler routes the queries.
type handler struct {
	ctx        context.Context
	zones      *zones
	local      []string
	reverse    []netip.Prefix
	kubernetes *pool
	upstream   *pool
}

func newHandler(ctx context.Context, cfg Config) (*handler, error) {
	if cfg.Directory == nil {
		return nil, errors.New("dns: Directory is required")
	}
	if !cfg.Upstream.IsValid() {
		return nil, errors.New("dns: Upstream is required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	zone := cfg.Zone
	if zone == "" {
		zone = "podexit.internal"
	}
	locals := cfg.LocalDomains
	if locals == nil {
		locals = []string{"cluster.local"}
	}
	h := &handler{
		ctx:      ctx,
		zones:    &zones{addr: cfg.Addr, dir: cfg.Directory, zone: canonical(zone)},
		upstream: newPool([]netip.AddrPort{cfg.Upstream}, cfg.Timeout, cfg.UpstreamDevice),
	}
	for _, d := range locals {
		h.local = append(h.local, canonical(d))
	}
	h.reverse = cfg.KubernetesReverse
	if len(h.local) > 0 || len(h.reverse) > 0 {
		if len(cfg.Kubernetes) == 0 {
			return nil, errors.New("dns: Kubernetes is required with local domains or reverse CIDRs")
		}
		h.kubernetes = newPool(cfg.Kubernetes, cfg.Timeout, "")
	}
	return h, nil
}

// canonical returns the lower case, fully qualified form of a domain.
func canonical(d string) string {
	return dns.Fqdn(strings.ToLower(d))
}

func (h *handler) isLocal(name string) bool {
	for _, d := range h.local {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// isKubernetesReverse reports whether name is a reverse name inside one of the
// Kubernetes CIDRs. Only the names below the CIDR count, its parents go upstream.
func (h *handler) isKubernetesReverse(name string) bool {
	for _, p := range h.reverse {
		f, suffix := addr.IPv4, "in-addr.arpa."
		if p.Addr().Is6() {
			f, suffix = addr.IPv6, "ip6.arpa."
		}
		if labels, ok := reverseLabels(name, suffix); ok {
			if _, inside := classifyReverse(labels, f, p, name); inside {
				return true
			}
		}
	}
	return false
}

// ServeDNS implements dns.Handler.
func (h *handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if r.Response {
		return
	}
	resp, name, qtype, upstream := h.resolve(w, r)
	client := w.RemoteAddr().String()
	if _, isTCP := w.RemoteAddr().(*net.TCPAddr); !isTCP {
		resp.Truncate(clientSize(r))
	}
	klog.V(4).InfoS("query", "name", name, "type", qtype, "client", client, "upstream", upstream, "rcode", dns.RcodeToString[resp.Rcode])
	if err := w.WriteMsg(resp); err != nil {
		klog.V(2).InfoS("writing the response failed", "client", client, "err", err)
	}
}

func (h *handler) resolve(w dns.ResponseWriter, r *dns.Msg) (resp *dns.Msg, name, qtype, upstream string) {
	if r.Opcode != dns.OpcodeQuery {
		return reply(r, dns.RcodeNotImplemented), "", "", "-"
	}
	if len(r.Question) != 1 {
		return reply(r, dns.RcodeFormatError), "", "", "-"
	}
	q := r.Question[0]
	name = strings.ToLower(q.Name)
	qtype = dns.TypeToString[q.Qtype]
	if q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
		return reply(r, dns.RcodeRefused), name, qtype, "-"
	}
	if m, ok := h.zones.answer(r, name); ok {
		return m, name, qtype, "-"
	}

	p := h.upstream
	if q.Qclass == dns.ClassINET && (h.isLocal(name) || h.isKubernetesReverse(name)) {
		p = h.kubernetes
	}
	release, ok := p.limit.take(w.RemoteAddr())
	if !ok {
		return reply(r, dns.RcodeRefused), name, qtype, "-"
	}
	defer release()
	_, isTCP := w.RemoteAddr().(*net.TCPAddr)
	m, srv, err := p.exchange(h.ctx, r, isTCP)
	if err != nil {
		klog.V(2).InfoS("no upstream answered", "name", name, "type", qtype, "err", err)
		return reply(r, dns.RcodeServerFailure), name, qtype, "-"
	}
	return m, name, qtype, srv
}

// clientSize returns the largest response a UDP client takes.
func clientSize(r *dns.Msg) int {
	if o := r.IsEdns0(); o != nil && int(o.UDPSize()) > minUDPSize {
		return int(o.UDPSize())
	}
	return minUDPSize
}

// newReply starts a response to r. It carries an OPT record if the query does,
// with the DO bit echoed.
func newReply(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	m.CheckingDisabled = r.CheckingDisabled
	if o := r.IsEdns0(); o != nil {
		m.SetEdns0(ednsSize, o.Do())
	}
	return m
}

// reply returns an empty response with the rcode.
func reply(r *dns.Msg, rcode int) *dns.Msg {
	m := newReply(r)
	m.Rcode = rcode
	return m
}
