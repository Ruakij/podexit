// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Ruakij/podexit/internal/addr"
)

// fake is an upstream server on loopback, UDP and TCP on one port.
type fake struct {
	addr netip.AddrPort

	mu   sync.Mutex
	reqs []*dns.Msg
	nets []string
}

// startFake serves h. A nil response from h drops the query.
func startFake(t *testing.T, h func(network string, r *dns.Msg) *dns.Msg) *fake {
	t.Helper()
	f := &fake{}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		network := "udp"
		if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
			network = "tcp"
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, r.Copy())
		f.nets = append(f.nets, network)
		f.mu.Unlock()
		if m := h(network, r); m != nil {
			_ = w.WriteMsg(m)
		}
	})
	var pc net.PacketConn
	var ln net.Listener
	var err error
	for range 20 {
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		_ = pc.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	f.addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: handler}, {Listener: ln, Handler: handler}} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func() { _ = s.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	return f
}

func (f *fake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func (f *fake) networks() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.nets...)
}

func (f *fake) request(i int) *dns.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[i]
}

// deadAddr is a loopback address nothing listens on.
func deadAddr(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = pc.Close()
	return a
}

// answerA answers a query with one A record.
func answerA(r *dns.Msg, ip string) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip).To4()}}
	return m
}

func answerWith(ip string) func(string, *dns.Msg) *dns.Msg {
	return func(_ string, r *dns.Msg) *dns.Msg { return answerA(r, ip) }
}

func servfail(_ string, r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeServerFailure)
	return m
}

func testAddr(t *testing.T) addr.Config {
	t.Helper()
	c, err := addr.New(netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fdc5:1a3e:9b07::/64"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// start runs a Server on a free loopback port and returns its address.
func start(t *testing.T, cfg Config) netip.AddrPort {
	t.Helper()
	if cfg.Timeout == 0 {
		cfg.Timeout = 500 * time.Millisecond
	}
	if cfg.Directory == nil {
		cfg.Directory = NewMemoryDirectory()
	}
	if !cfg.Addr.Has(addr.IPv4) && !cfg.Addr.Has(addr.IPv6) {
		cfg.Addr = testAddr(t)
	}
	ctx, cancel := context.WithCancel(t.Context())
	s, err := New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); s.Wait() })
	var lerr error
	for range 20 {
		if lerr = s.SetListeners([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}); lerr == nil {
			break
		}
	}
	if lerr != nil {
		t.Fatal(lerr)
	}
	return s.Addrs()[0]
}

func newQuery(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	return m
}

func exchange(t *testing.T, server netip.AddrPort, network string, m *dns.Msg) *dns.Msg {
	t.Helper()
	c := dns.Client{Net: network, Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, server.String())
	if err != nil {
		t.Fatalf("%s query %s: %v", network, m.Question[0].Name, err)
	}
	return resp
}

func ask(t *testing.T, server netip.AddrPort, name string, qtype uint16) *dns.Msg {
	t.Helper()
	return exchange(t, server, "udp", newQuery(name, qtype))
}

func firstA(t *testing.T, m *dns.Msg) string {
	t.Helper()
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("want one answer, got rcode %s, %d answers", dns.RcodeToString[m.Rcode], len(m.Answer))
	}
	a, ok := m.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("want an A record, got %T", m.Answer[0])
	}
	return a.A.String()
}

func TestSplitRouting(t *testing.T) {
	kube := startFake(t, answerWith("10.0.0.1"))
	up := startFake(t, answerWith("192.0.2.1"))
	s := start(t, Config{
		Kubernetes:   []netip.AddrPort{kube.addr},
		Upstream:     up.addr,
		LocalDomains: []string{"cluster.local", "Corp.Example"},
	})

	for _, tc := range []struct {
		name string
		want string
	}{
		{"web.default.svc.cluster.local", "10.0.0.1"},
		{"cluster.local", "10.0.0.1"},
		{"WEB.Default.SVC.CLUSTER.LOCAL", "10.0.0.1"},
		{"db.corp.example", "10.0.0.1"},
		{"example.org", "192.0.2.1"},
		{"notcluster.local", "192.0.2.1"},
		{"cluster.local.example.org", "192.0.2.1"},
	} {
		if got := firstA(t, ask(t, s, tc.name, dns.TypeA)); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
	if kube.count() != 4 || up.count() != 3 {
		t.Errorf("kube got %d queries, upstream %d, want 4 and 3", kube.count(), up.count())
	}
}

func TestKubernetesReverseRouting(t *testing.T) {
	kube := startFake(t, func(_ string, r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 30}, Ptr: "kube."}}
		return m
	})
	up := startFake(t, answerWith("192.0.2.1"))
	s := start(t, Config{
		Kubernetes: []netip.AddrPort{kube.addr},
		Upstream:   up.addr,
		KubernetesReverse: []netip.Prefix{
			netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("10.43.0.0/16"),
			netip.MustParsePrefix("fd42::/56"), netip.MustParsePrefix("fd43::/112"),
		},
	})
	v6 := func(a string) string {
		r, _ := dns.ReverseAddr(a)
		return r
	}
	for _, tc := range []struct {
		name string
		kube bool
	}{
		{"5.1.42.10.in-addr.arpa", true},
		{"9.9.43.10.in-addr.arpa", true},
		{"42.10.in-addr.arpa", true},
		{"10.in-addr.arpa", false},
		{"5.1.44.10.in-addr.arpa", false},
		{"5.198.18.198.in-addr.arpa", false},
		{v6("fd42::1:2"), true},
		{v6("fd43::5"), true},
		{v6("fd44::5"), false},
	} {
		before := kube.count()
		ask(t, s, tc.name, dns.TypePTR)
		if got := kube.count() > before; got != tc.kube {
			t.Errorf("%s: sent to kubernetes = %v, want %v", tc.name, got, tc.kube)
		}
	}
}

func TestPreservesIDAndCase(t *testing.T) {
	up := startFake(t, answerWith("192.0.2.1"))
	s := start(t, Config{Kubernetes: []netip.AddrPort{up.addr}, Upstream: up.addr})
	q := newQuery("ExAmPlE.oRg", dns.TypeA)
	q.Id = 4711
	resp := exchange(t, s, "udp", q)
	if resp.Id != 4711 || resp.Question[0].Name != "ExAmPlE.oRg." {
		t.Errorf("got id %d, question %q", resp.Id, resp.Question[0].Name)
	}
}

func TestFailover(t *testing.T) {
	t.Run("dead server", func(t *testing.T) {
		live := startFake(t, answerWith("10.0.0.1"))
		up := startFake(t, answerWith("192.0.2.1"))
		s := start(t, Config{Kubernetes: []netip.AddrPort{deadAddr(t), live.addr}, Upstream: up.addr})
		if got := firstA(t, ask(t, s, "a.cluster.local", dns.TypeA)); got != "10.0.0.1" {
			t.Errorf("got %s", got)
		}
	})
	t.Run("SERVFAIL and the last good server is tried first", func(t *testing.T) {
		bad := startFake(t, servfail)
		live := startFake(t, answerWith("10.0.0.1"))
		up := startFake(t, answerWith("192.0.2.1"))
		s := start(t, Config{Kubernetes: []netip.AddrPort{bad.addr, live.addr}, Upstream: up.addr})
		for range 3 {
			if got := firstA(t, ask(t, s, "a.cluster.local", dns.TypeA)); got != "10.0.0.1" {
				t.Errorf("got %s", got)
			}
		}
		if bad.count() != 1 || live.count() != 3 {
			t.Errorf("failing server got %d queries, good one %d, want 1 and 3", bad.count(), live.count())
		}
	})
	t.Run("NXDOMAIN is final", func(t *testing.T) {
		nx := startFake(t, func(_ string, r *dns.Msg) *dns.Msg {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeNameError)
			return m
		})
		live := startFake(t, answerWith("10.0.0.1"))
		s := start(t, Config{Kubernetes: []netip.AddrPort{nx.addr, live.addr}, Upstream: live.addr})
		if rc := ask(t, s, "a.cluster.local", dns.TypeA).Rcode; rc != dns.RcodeNameError {
			t.Errorf("got %s", dns.RcodeToString[rc])
		}
		if live.count() != 0 {
			t.Errorf("second server was asked after NXDOMAIN")
		}
	})
	t.Run("all fail", func(t *testing.T) {
		bad := startFake(t, servfail)
		up := startFake(t, answerWith("192.0.2.1"))
		s := start(t, Config{Kubernetes: []netip.AddrPort{bad.addr, deadAddr(t)}, Upstream: deadAddr(t)})
		_ = up
		if rc := ask(t, s, "a.cluster.local", dns.TypeA).Rcode; rc != dns.RcodeServerFailure {
			t.Errorf("kube: got %s", dns.RcodeToString[rc])
		}
		if rc := ask(t, s, "example.org", dns.TypeA).Rcode; rc != dns.RcodeServerFailure {
			t.Errorf("upstream: got %s", dns.RcodeToString[rc])
		}
	})
	t.Run("silent server", func(t *testing.T) {
		silent := startFake(t, func(string, *dns.Msg) *dns.Msg { return nil })
		live := startFake(t, answerWith("10.0.0.1"))
		s := start(t, Config{Kubernetes: []netip.AddrPort{silent.addr, live.addr}, Upstream: live.addr, Timeout: 200 * time.Millisecond})
		if got := firstA(t, ask(t, s, "a.cluster.local", dns.TypeA)); got != "10.0.0.1" {
			t.Errorf("got %s", got)
		}
	})
}

func bigTXT(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	for range 10 {
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{strings.Repeat("x", 200)},
		})
	}
	return m
}

func TestTruncation(t *testing.T) {
	up := startFake(t, func(network string, r *dns.Msg) *dns.Msg {
		m := bigTXT(r)
		if network == "udp" {
			m.Answer = nil
			m.Truncated = true
		}
		return m
	})
	s := start(t, Config{Kubernetes: []netip.AddrPort{up.addr}, Upstream: up.addr})

	t.Run("UDP client with EDNS gets the full answer", func(t *testing.T) {
		m := newQuery("big.example.org", dns.TypeTXT)
		m.SetEdns0(4096, false)
		resp := exchange(t, s, "udp", m)
		if resp.Truncated || len(resp.Answer) != 10 {
			t.Errorf("truncated %v, %d answers", resp.Truncated, len(resp.Answer))
		}
		if got := up.networks(); len(got) != 2 || got[0] != "udp" || got[1] != "tcp" {
			t.Errorf("upstream saw %v", got)
		}
	})
	t.Run("UDP client without EDNS gets TC for an answer over 512 bytes", func(t *testing.T) {
		resp := exchange(t, s, "udp", newQuery("big.example.org", dns.TypeTXT))
		if !resp.Truncated || resp.Len() > 512 {
			t.Errorf("truncated %v, size %d", resp.Truncated, resp.Len())
		}
	})
	t.Run("TCP client goes over TCP", func(t *testing.T) {
		before := len(up.networks())
		resp := exchange(t, s, "tcp", newQuery("big.example.org", dns.TypeTXT))
		if resp.Truncated || len(resp.Answer) != 10 {
			t.Errorf("truncated %v, %d answers", resp.Truncated, len(resp.Answer))
		}
		if got := up.networks()[before:]; len(got) != 1 || got[0] != "tcp" {
			t.Errorf("upstream saw %v", got)
		}
	})
}

func TestTruncationRetryFails(t *testing.T) {
	// UDP only: the TCP port of the upstream does not exist.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Truncated = true
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	up := pc.LocalAddr().(*net.UDPAddr).AddrPort()

	s := start(t, Config{Kubernetes: []netip.AddrPort{up}, Upstream: up})
	if resp := ask(t, s, "example.org", dns.TypeTXT); !resp.Truncated {
		t.Errorf("the truncated answer is not passed on")
	}
}

func TestEDNSPassthrough(t *testing.T) {
	const optCode = 0xFDE9
	up := startFake(t, func(_ string, r *dns.Msg) *dns.Msg {
		m := answerA(r, "192.0.2.1")
		m.SetEdns0(1400, true)
		m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: optCode, Data: []byte("back")})
		return m
	})
	s := start(t, Config{Kubernetes: []netip.AddrPort{up.addr}, Upstream: up.addr})

	q := newQuery("example.org", dns.TypeA)
	q.SetEdns0(4000, true)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: optCode, Data: []byte("there")})
	q.CheckingDisabled = true
	resp := exchange(t, s, "udp", q)

	got := up.request(0)
	o := got.IsEdns0()
	if o == nil || !o.Do() || o.UDPSize() != 4000 || !got.CheckingDisabled {
		t.Fatalf("upstream saw OPT %v, CD %v", o, got.CheckingDisabled)
	}
	if l, ok := o.Option[0].(*dns.EDNS0_LOCAL); !ok || string(l.Data) != "there" {
		t.Errorf("upstream saw option %v", o.Option)
	}
	ro := resp.IsEdns0()
	if ro == nil || !ro.Do() || ro.UDPSize() != 1400 {
		t.Fatalf("client got OPT %v", ro)
	}
	if l, ok := ro.Option[0].(*dns.EDNS0_LOCAL); !ok || string(l.Data) != "back" {
		t.Errorf("client got option %v", ro.Option)
	}
}

func TestRefusesTransfersAndOtherOpcodes(t *testing.T) {
	up := startFake(t, answerWith("192.0.2.1"))
	s := start(t, Config{Kubernetes: []netip.AddrPort{up.addr}, Upstream: up.addr})
	if rc := exchange(t, s, "tcp", newQuery("example.org", dns.TypeAXFR)).Rcode; rc != dns.RcodeRefused {
		t.Errorf("AXFR: got %s", dns.RcodeToString[rc])
	}
	q := newQuery("example.org", dns.TypeA)
	q.Opcode = dns.OpcodeNotify
	if rc := exchange(t, s, "udp", q).Rcode; rc != dns.RcodeNotImplemented {
		t.Errorf("NOTIFY: got %s", dns.RcodeToString[rc])
	}
	if up.count() != 0 {
		t.Errorf("upstream was asked")
	}
}

func TestNewChecks(t *testing.T) {
	up := netip.MustParseAddrPort("127.0.0.1:53")
	for name, cfg := range map[string]Config{
		"no directory":  {Upstream: up, Kubernetes: []netip.AddrPort{up}},
		"no upstream":   {Directory: NewMemoryDirectory(), Kubernetes: []netip.AddrPort{up}},
		"no kubernetes": {Directory: NewMemoryDirectory(), Upstream: up},
		"reverse only":  {Directory: NewMemoryDirectory(), Upstream: up, LocalDomains: []string{}, KubernetesReverse: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}},
	} {
		if _, err := New(t.Context(), cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := New(t.Context(), Config{Directory: NewMemoryDirectory(), Upstream: up, LocalDomains: []string{}}); err != nil {
		t.Errorf("no local domains: %v", err)
	}
}

func freeAddr(t *testing.T) netip.AddrPort {
	t.Helper()
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := pc.LocalAddr().(*net.UDPAddr).AddrPort()
		_ = pc.Close()
		if ln, err := net.Listen("tcp", a.String()); err == nil {
			_ = ln.Close()
			return a
		}
	}
	t.Fatal("no free port")
	return netip.AddrPort{}
}

func serves(a netip.AddrPort) bool {
	c := dns.Client{Net: "udp", Timeout: 300 * time.Millisecond}
	_, _, err := c.Exchange(newQuery("example.org", dns.TypeA), a.String())
	if err != nil {
		return false
	}
	c.Net = "tcp"
	_, _, err = c.Exchange(newQuery("example.org", dns.TypeA), a.String())
	return err == nil
}

func TestListenerSet(t *testing.T) {
	up := startFake(t, answerWith("192.0.2.1"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err := New(ctx, Config{Directory: NewMemoryDirectory(), Addr: testAddr(t), Kubernetes: []netip.AddrPort{up.addr}, Upstream: up.addr, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	a, b := freeAddr(t), freeAddr(t)

	if err := s.SetListeners([]netip.AddrPort{a}); err != nil {
		t.Fatal(err)
	}
	if !serves(a) || serves(b) {
		t.Fatal("want only a served")
	}
	if err := s.SetListeners([]netip.AddrPort{a, b}); err != nil {
		t.Fatal(err)
	}
	if !serves(a) || !serves(b) {
		t.Fatal("want a and b served")
	}
	if err := s.SetListeners([]netip.AddrPort{b}); err != nil {
		t.Fatal(err)
	}
	if serves(a) || !serves(b) {
		t.Fatal("want only b served")
	}

	// A busy port fails alone and is retried by the next call.
	busy, err := net.ListenPacket("udp", a.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetListeners([]netip.AddrPort{a, b}); err == nil {
		t.Error("no error for the busy port")
	}
	if !serves(b) {
		t.Error("b stopped with the failed a")
	}
	_ = busy.Close()
	if err := s.SetListeners([]netip.AddrPort{a, b}); err != nil || !serves(a) {
		t.Errorf("retry: %v", err)
	}

	if err := s.SetListeners(nil); err != nil || serves(a) || serves(b) {
		t.Errorf("empty set: %v", err)
	}
	if err := s.SetListeners([]netip.AddrPort{a}); err != nil {
		t.Fatal(err)
	}
	cancel()
	s.Wait()
	if serves(a) {
		t.Error("a served after the context ended")
	}
	if err := s.SetListeners([]netip.AddrPort{a}); err == nil {
		t.Error("SetListeners after stop returned no error")
	}
}

// The client proves its tunnel with the PTR of the gateway tunnel address, so the
// gateway answers it without asking any upstream or kube-dns.
func TestGatewayPTRNeedsNoUpstream(t *testing.T) {
	s := start(t, Config{Kubernetes: []netip.AddrPort{deadAddr(t)}, Upstream: deadAddr(t)})
	for _, gw := range []string{"198.19.0.1", "fdc5:1a3e:9b07::1"} {
		name, err := dns.ReverseAddr(gw)
		if err != nil {
			t.Fatal(err)
		}
		m := ask(t, s, name, dns.TypePTR)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Errorf("%s: %s with %d answers", gw, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
	}
}
