// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest && linux

package dns

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"

	"github.com/Ruakij/podexit/internal/tunnel/nstest"
)

// link connects a and b with a veth pair, gives the ends the addresses aAddr and bAddr
// (CIDR notation) and brings both up.
func link(t *testing.T, a *nstest.NS, aName, aAddr string, b *nstest.NS, bName, bAddr string) {
	t.Helper()
	v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: aName}, PeerName: bName, PeerNamespace: netlink.NsFd(int(b.Fd))}
	if err := a.H.LinkAdd(v); err != nil {
		t.Fatalf("add veth %s: %v", aName, err)
	}
	for _, e := range []struct {
		ns         *nstest.NS
		name, addr string
	}{{a, aName, aAddr}, {b, bName, bAddr}} {
		l, err := e.ns.H.LinkByName(e.name)
		if err != nil {
			t.Fatal(err)
		}
		ad, err := netlink.ParseAddr(e.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.ns.H.AddrAdd(l, ad); err != nil {
			t.Fatal(err)
		}
		if err := e.ns.H.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
}

// resolver serves DNS on the address in ns and counts the queries.
func resolver(t *testing.T, ns *nstest.NS, a netip.AddrPort) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	var pc net.PacketConn
	ns.Do(t, func() {
		var err error
		if pc, err = net.ListenPacket("udp", a.String()); err != nil {
			t.Fatal(err)
		}
	})
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		n.Add(1)
		_ = w.WriteMsg(answerWith("192.0.2.1")("udp", r))
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return &n
}

// The upstream pool bound to the exit interface reaches the resolver over it. While the
// interface is down, the query fails and nothing reaches the resolver behind eth0, which
// an unbound pool uses through the lower-priority default route.
func TestUpstreamBoundToExitInterface(t *testing.T) {
	gw, viaEth0, viaExit := nstest.NewNS(t, "dns-gw"), nstest.NewNS(t, "dns-eth0"), nstest.NewNS(t, "dns-exit")
	link(t, gw, "eth0", "10.8.0.1/24", viaEth0, "gw", "10.8.0.2/24")
	link(t, gw, "tun0", "10.9.0.1/24", viaExit, "gw", "10.9.0.2/24")
	upstream := netip.MustParseAddrPort("192.0.2.53:53")
	// Both sides answer for the upstream address, as the internet does behind either path.
	for _, p := range []*nstest.NS{viaEth0, viaExit} {
		l, err := p.H.LinkByName("lo")
		if err != nil {
			t.Fatal(err)
		}
		a, _ := netlink.ParseAddr("192.0.2.53/32")
		if err := p.H.AddrAdd(l, a); err != nil {
			t.Fatal(err)
		}
		if err := p.H.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	eth0Queries, exitQueries := resolver(t, viaEth0, upstream), resolver(t, viaExit, upstream)
	for _, r := range []struct{ gw, dev string }{{"10.9.0.2", "tun0"}, {"10.8.0.2", "eth0"}} {
		l, err := gw.H.LinkByName(r.dev)
		if err != nil {
			t.Fatal(err)
		}
		prio := 0
		if r.dev == "eth0" {
			prio = 100
		}
		if err := gw.H.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: net.ParseIP(r.gw), Priority: prio}); err != nil {
			t.Fatal(err)
		}
	}

	ask := func(device string) error {
		var err error
		gw.Do(t, func() {
			p := newPool([]netip.AddrPort{upstream}, 500*time.Millisecond, device)
			_, _, err = p.exchange(context.Background(), newQuery("example.org.", dns.TypeA), false)
		})
		return err
	}

	if err := ask("tun0"); err != nil {
		t.Fatalf("bound query with the exit up: %v", err)
	}
	if exitQueries.Load() != 1 || eth0Queries.Load() != 0 {
		t.Fatalf("exit up: resolver behind the exit got %d queries, behind eth0 %d, want 1 and 0", exitQueries.Load(), eth0Queries.Load())
	}

	l, err := gw.H.LinkByName("tun0")
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.H.LinkSetDown(l); err != nil {
		t.Fatal(err)
	}
	if err := ask("tun0"); err == nil {
		t.Fatal("bound query with the exit down succeeded")
	}
	if eth0Queries.Load() != 0 {
		t.Fatalf("a bound query left over eth0 while the exit was down: %d queries", eth0Queries.Load())
	}
	// Without the binding the same query takes the default route over eth0, which is the
	// leak the binding closes.
	if err := ask(""); err != nil {
		t.Fatalf("unbound query with the exit down: %v", err)
	}
	if eth0Queries.Load() != 1 {
		t.Fatalf("unbound query: resolver behind eth0 got %d queries, want 1", eth0Queries.Load())
	}
}

// A loopback upstream is the resolver of the VPN client in the same pod. Binding its
// socket to the exit interface would send the query into the VPN, so it stays unbound
// and reaches lo.
func TestLoopbackUpstreamIgnoresTheExitBinding(t *testing.T) {
	gw, peer := nstest.NewNS(t, "dns-lo-gw"), nstest.NewNS(t, "dns-lo-peer")
	link(t, gw, "tun0", "10.9.0.1/24", peer, "gw", "10.9.0.2/24")
	lo, err := gw.H.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.H.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	tun, err := gw.H.LinkByName("tun0")
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.H.RouteAdd(&netlink.Route{LinkIndex: tun.Attrs().Index, Gw: net.ParseIP("10.9.0.2")}); err != nil {
		t.Fatal(err)
	}
	upstream := netip.MustParseAddrPort("127.0.0.1:5353")
	queries := resolver(t, gw, upstream)

	var err2 error
	gw.Do(t, func() {
		p := newPool([]netip.AddrPort{upstream}, 500*time.Millisecond, "tun0")
		_, _, err2 = p.exchange(context.Background(), newQuery("example.org.", dns.TypeA), false)
	})
	if err2 != nil {
		t.Fatalf("query to the loopback upstream with the exit binding: %v", err2)
	}
	if queries.Load() != 1 {
		t.Fatalf("the loopback resolver got %d queries, want 1", queries.Load())
	}
}
