// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"net/netip"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/Ruakij/podexit/internal/addr"
)

type zoneEnv struct {
	server netip.AddrPort
	cfg    addr.Config
	kube   *fake
	up     *fake
	v4, v6 netip.Addr
}

func startZone(t *testing.T) *zoneEnv {
	t.Helper()
	e := &zoneEnv{cfg: testAddr(t)}
	e.kube = startFake(t, answerWith("10.0.0.1"))
	e.up = startFake(t, answerWith("192.0.2.1"))
	dir := NewMemoryDirectory()
	pod := netip.MustParseAddr("10.42.1.5")
	var err error
	if e.v4, err = e.cfg.PodIPv4(pod); err != nil {
		t.Fatal(err)
	}
	if e.v6, err = e.cfg.PodIPv6(pod); err != nil {
		t.Fatal(err)
	}
	dir.Set("media", "web-0", e.v4, e.v6)
	dir.Set("media", "v6only", netip.Addr{}, netip.MustParseAddr("fdc5:1a3e:9b07::1234"))
	e.server = start(t, Config{Addr: e.cfg, Directory: dir, Kubernetes: []netip.AddrPort{e.kube.addr}, Upstream: e.up.addr})
	return e
}

func (e *zoneEnv) notForwarded(t *testing.T) {
	t.Helper()
	if e.kube.count()+e.up.count() != 0 {
		t.Errorf("a query was forwarded (kube %d, upstream %d)", e.kube.count(), e.up.count())
	}
}

func soaIn(m *dns.Msg) *dns.SOA {
	for _, rr := range m.Ns {
		if s, ok := rr.(*dns.SOA); ok {
			return s
		}
	}
	return nil
}

func TestZoneAddresses(t *testing.T) {
	e := startZone(t)

	a := ask(t, e.server, "web-0.media.podexit.internal", dns.TypeA)
	if got := firstA(t, a); got != e.v4.String() || !a.Authoritative {
		t.Errorf("A: got %s, AA %v, want %s", got, a.Authoritative, e.v4)
	}
	aaaa := ask(t, e.server, "web-0.media.podexit.internal", dns.TypeAAAA)
	if len(aaaa.Answer) != 1 || aaaa.Answer[0].(*dns.AAAA).AAAA.String() != e.v6.String() {
		t.Errorf("AAAA: got %v", aaaa.Answer)
	}
	anyQ := ask(t, e.server, "web-0.media.podexit.internal", dns.TypeANY)
	if len(anyQ.Answer) != 2 {
		t.Errorf("ANY: got %v", anyQ.Answer)
	}
	gw := ask(t, e.server, "gateway.podexit.internal", dns.TypeA)
	if got := firstA(t, gw); got != e.cfg.Gateway(addr.IPv4).String() {
		t.Errorf("gateway A: got %s", got)
	}
	gw6 := ask(t, e.server, "gateway.podexit.internal", dns.TypeAAAA)
	if len(gw6.Answer) != 1 || gw6.Answer[0].(*dns.AAAA).AAAA.String() != e.cfg.Gateway(addr.IPv6).String() {
		t.Errorf("gateway AAAA: got %v", gw6.Answer)
	}

	up := ask(t, e.server, "WEB-0.Media.PodExit.Internal", dns.TypeA)
	if firstA(t, up) != e.v4.String() || up.Answer[0].Header().Name != "WEB-0.Media.PodExit.Internal." {
		t.Errorf("case: got %v", up.Answer)
	}
	e.notForwarded(t)
}

func TestZoneNegativeAnswers(t *testing.T) {
	e := startZone(t)

	for _, tc := range []struct {
		name  string
		qtype uint16
		rcode int
	}{
		{"nope.media.podexit.internal", dns.TypeA, dns.RcodeNameError},
		{"nope.media.podexit.internal", dns.TypeAAAA, dns.RcodeNameError},
		{"web-0.other.podexit.internal", dns.TypeA, dns.RcodeNameError},
		{"a.b.c.podexit.internal", dns.TypeA, dns.RcodeNameError},
		{"media.podexit.internal", dns.TypeA, dns.RcodeNameError},
		{"gateway.podexit.internal", dns.TypeTXT, dns.RcodeSuccess},
		{"web-0.media.podexit.internal", dns.TypeTXT, dns.RcodeSuccess},
		{"v6only.media.podexit.internal", dns.TypeA, dns.RcodeSuccess},
		{"podexit.internal", dns.TypeA, dns.RcodeSuccess},
		{"podexit.internal", dns.TypeNS, dns.RcodeSuccess},
	} {
		m := ask(t, e.server, tc.name, tc.qtype)
		s := soaIn(m)
		if m.Rcode != tc.rcode || len(m.Answer) != 0 || s == nil || s.Hdr.Name != "podexit.internal." || s.Minttl != negativeTTL {
			t.Errorf("%s %s: rcode %s, %d answers, soa %v", tc.name, dns.TypeToString[tc.qtype], dns.RcodeToString[m.Rcode], len(m.Answer), s)
		}
	}
	if m := ask(t, e.server, "v6only.media.podexit.internal", dns.TypeAAAA); len(m.Answer) != 1 {
		t.Errorf("v6only AAAA: %v", m.Answer)
	}
	apex := ask(t, e.server, "podexit.internal", dns.TypeSOA)
	if len(apex.Answer) != 1 || apex.Answer[0].Header().Rrtype != dns.TypeSOA {
		t.Errorf("apex SOA: %v", apex.Answer)
	}
	e.notForwarded(t)
}

func TestZonePTR(t *testing.T) {
	e := startZone(t)

	ptr := func(a netip.Addr) *dns.Msg {
		name, err := dns.ReverseAddr(a.String())
		if err != nil {
			t.Fatal(err)
		}
		return ask(t, e.server, name, dns.TypePTR)
	}
	want := func(m *dns.Msg, target string) {
		t.Helper()
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || m.Answer[0].(*dns.PTR).Ptr != target || !m.Authoritative {
			t.Errorf("want PTR %s, got rcode %s %v", target, dns.RcodeToString[m.Rcode], m.Answer)
		}
	}
	want(ptr(e.v4), "web-0.media.podexit.internal.")
	want(ptr(e.v6), "web-0.media.podexit.internal.")
	want(ptr(e.cfg.Gateway(addr.IPv4)), "gateway.podexit.internal.")
	want(ptr(e.cfg.Gateway(addr.IPv6)), "gateway.podexit.internal.")

	// Unknown addresses of both prefixes and their SOA owners.
	for _, tc := range []struct {
		a    string
		apex string
	}{
		{"198.18.7.7", "18.198.in-addr.arpa."},
		{"198.19.200.1", "19.198.in-addr.arpa."},
		{"fdc5:1a3e:9b07::dead:beef", "0.0.0.0.7.0.b.9.e.3.a.1.5.c.d.f.ip6.arpa."},
	} {
		m := ptr(netip.MustParseAddr(tc.a))
		s := soaIn(m)
		if m.Rcode != dns.RcodeNameError || s == nil || s.Hdr.Name != tc.apex {
			t.Errorf("%s: rcode %s, soa %v", tc.a, dns.RcodeToString[m.Rcode], s)
		}
	}
	if m := ask(t, e.server, mustReverse(t, e.v4), dns.TypeA); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || soaIn(m) == nil {
		t.Errorf("A at a PTR name: %v", m)
	}
	e.notForwarded(t)
}

// The name a PTR answer gives resolves, also for a pod with dots in its name.
func TestZonePodNameWithDots(t *testing.T) {
	e := startZone(t)
	dir := NewMemoryDirectory()
	dir.Set("media", "web.v1", e.v4, e.v6)
	s := start(t, Config{Addr: e.cfg, Directory: dir, Kubernetes: []netip.AddrPort{e.kube.addr}, Upstream: e.up.addr})
	ptr := ask(t, s, mustReverse(t, e.v4), dns.TypePTR)
	if len(ptr.Answer) != 1 {
		t.Fatalf("PTR answers %v", ptr.Answer)
	}
	name := ptr.Answer[0].(*dns.PTR).Ptr
	if m := ask(t, s, name, dns.TypeA); len(m.Answer) != 1 {
		t.Errorf("PTR gives %s, but A of it answers %s", name, dns.RcodeToString[m.Rcode])
	}
}

func mustReverse(t *testing.T, a netip.Addr) string {
	t.Helper()
	n, err := dns.ReverseAddr(a.String())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReverseZoneEdges(t *testing.T) {
	e := startZone(t)

	// Parents of tunnel names inside the prefix exist, so a resolver that
	// minimises the query name still gets to the PTR.
	for _, n := range []string{
		"18.198.in-addr.arpa.",
		"1.18.198.in-addr.arpa.",
		"0.0.0.0.7.0.b.9.e.3.a.1.5.c.d.f.ip6.arpa.",
		"a.0.0.0.0.7.0.b.9.e.3.a.1.5.c.d.f.ip6.arpa.",
	} {
		m := ask(t, e.server, n, dns.TypePTR)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || soaIn(m) == nil {
			t.Errorf("%s: rcode %s, %d answers", n, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
	}
	// Names no address has.
	for _, n := range []string{
		"x.18.198.in-addr.arpa.",
		"1.2.3.4.5.18.198.in-addr.arpa.",
		"256.1.18.198.in-addr.arpa.",
		"01.1.18.198.in-addr.arpa.",
		"g.0.0.0.0.7.0.b.9.e.3.a.1.5.c.d.f.ip6.arpa.",
		"10.0.0.0.0.7.0.b.9.e.3.a.1.5.c.d.f.ip6.arpa.",
	} {
		if m := ask(t, e.server, n, dns.TypePTR); m.Rcode != dns.RcodeNameError {
			t.Errorf("%s: rcode %s", n, dns.RcodeToString[m.Rcode])
		}
	}
	e.notForwarded(t)

	// Names outside the tunnel prefixes go to the upstream.
	for _, n := range []string{
		"198.in-addr.arpa.",
		"1.1.1.10.in-addr.arpa.",
		"1.0.0.20.198.in-addr.arpa.",
		"1.0.0.0.ip6.arpa.",
		"7.0.b.9.e.3.a.1.5.c.d.f.ip6.arpa.",
	} {
		ask(t, e.server, n, dns.TypePTR)
	}
	if e.up.count() != 5 {
		t.Errorf("upstream got %d queries, want 5", e.up.count())
	}
}

func TestZoneConfigurable(t *testing.T) {
	cfg := testAddr(t)
	dir := NewMemoryDirectory()
	dir.Set("ns", "p", netip.MustParseAddr("198.18.0.9"), netip.Addr{})
	up := startFake(t, answerWith("192.0.2.1"))
	s := start(t, Config{Addr: cfg, Directory: dir, Zone: "Pods.Example.", Kubernetes: []netip.AddrPort{up.addr}, Upstream: up.addr})
	if got := firstA(t, ask(t, s, "p.ns.pods.example", dns.TypeA)); got != "198.18.0.9" {
		t.Errorf("got %s", got)
	}
	if got := firstA(t, ask(t, s, "p.ns.podexit.internal", dns.TypeA)); got != "192.0.2.1" {
		t.Errorf("default zone is still served: %s", got)
	}
}

func TestIPv4Off(t *testing.T) {
	cfg, err := addr.New(netip.Prefix{}, netip.Prefix{}, netip.MustParsePrefix("fdc5:1a3e:9b07::/64"))
	if err != nil {
		t.Fatal(err)
	}
	up := startFake(t, answerWith("192.0.2.1"))
	s := start(t, Config{Addr: cfg, Kubernetes: []netip.AddrPort{up.addr}, Upstream: up.addr})
	if m := ask(t, s, "gateway.podexit.internal", dns.TypeA); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("A: %v", m)
	}
	// With the IPv4 tunnel off, the IPv4 reverse zone is not ours.
	if got := firstA(t, ask(t, s, "1.0.0.198.in-addr.arpa", dns.TypeA)); got != "192.0.2.1" {
		t.Errorf("got %s", got)
	}
}

func TestMemoryDirectory(t *testing.T) {
	d := NewMemoryDirectory()
	a4, a6 := netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("fdc5::1")
	b4 := netip.MustParseAddr("198.18.0.2")
	d.Set("ns", "p", a4, a6)
	if v4, v6, ok := d.Lookup("ns", "p"); !ok || v4 != a4 || v6 != a6 {
		t.Errorf("Lookup: %v %v %v", v4, v6, ok)
	}
	if ns, p, ok := d.Reverse(a6); !ok || ns != "ns" || p != "p" {
		t.Errorf("Reverse: %v %v %v", ns, p, ok)
	}
	d.Set("ns", "p", b4, netip.Addr{})
	if _, _, ok := d.Reverse(a4); ok {
		t.Error("old address still resolves")
	}
	if _, _, ok := d.Reverse(a6); ok {
		t.Error("old v6 address still resolves")
	}
	d.Delete("ns", "p")
	if _, _, ok := d.Lookup("ns", "p"); ok {
		t.Error("deleted pod found")
	}
	if _, _, ok := d.Reverse(b4); ok {
		t.Error("deleted address resolves")
	}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := netip.AddrFrom4([4]byte{198, 18, 1, byte(i)})
			for range 200 {
				d.Set("ns", "c", a, netip.Addr{})
				d.Lookup("ns", "c")
				d.Reverse(a)
				d.Delete("ns", "c")
			}
		}()
	}
	wg.Wait()
}
