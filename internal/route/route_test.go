// SPDX-License-Identifier: GPL-3.0-only

package route

import (
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/Ruakij/podexit/internal/addr"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }

func TestFromNetlink(t *testing.T) {
	_, cidr, _ := net.ParseCIDR("10.0.0.0/8")
	_, cidr6, _ := net.ParseCIDR("fd42::/55")
	cases := []struct {
		name   string
		in     netlink.Route
		want   Route
		wantOK bool
	}{
		{"v4 default without dst", netlink.Route{Type: 1, Table: 254, LinkIndex: 2, Gw: net.ParseIP("10.42.0.1")},
			Route{Dst: pfx("0.0.0.0/0"), Gw: ip("10.42.0.1"), LinkIndex: 2}, true},
		{"v6 default without dst", netlink.Route{Type: 1, Table: 254, LinkIndex: 2, Gw: net.ParseIP("fe80::1")},
			Route{Dst: pfx("::/0"), Gw: ip("fe80::1"), LinkIndex: 2}, true},
		{"v6 default without dst or gw", netlink.Route{Type: 1, Table: 254, LinkIndex: 3, Family: afInet6},
			Route{Dst: pfx("::/0"), LinkIndex: 3}, true},
		{"v4 cidr", netlink.Route{Type: 1, Table: 254, LinkIndex: 2, Dst: cidr, Gw: net.ParseIP("10.42.0.1").To4(), Protocol: ProtoPodexit, MTU: 1300},
			Route{Dst: pfx("10.0.0.0/8"), Gw: ip("10.42.0.1"), LinkIndex: 2, MTU: 1300}, true},
		{"v6 cidr onlink", netlink.Route{Type: 1, Table: 254, LinkIndex: 2, Dst: cidr6, Gw: net.ParseIP("fe80::1"), Flags: rtnhFOnlink},
			Route{Dst: pfx("fd42::/55"), Gw: ip("fe80::1"), LinkIndex: 2, OnLink: true}, true},
		{"multipath default", netlink.Route{Type: 1, Table: 254, Family: afInet6, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 4, Gw: net.ParseIP("fe80::9")}}},
			Route{Dst: pfx("::/0"), Gw: ip("fe80::9"), LinkIndex: 4}, true},
		{"blackhole", netlink.Route{Type: 6, Table: 254, Dst: cidr}, Route{}, false},
		{"other table", netlink.Route{Type: 1, Table: 51820, Dst: cidr}, Route{}, false},
	}
	for _, c := range cases {
		got, ok := fromNetlink(c.in)
		if ok != c.wantOK {
			t.Errorf("%s: ok = %v", c.name, ok)
			continue
		}
		got.raw = nil
		got.owned, got.connected = false, false
		if ok && !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v want %+v", c.name, got, c.want)
		}
	}
	r, _ := fromNetlink(netlink.Route{Type: 1, Table: 254, LinkIndex: 2, Dst: cidr, Protocol: ProtoPodexit})
	if !r.owned || r.connected || r.raw == nil {
		t.Errorf("owned route = %+v", r)
	}
	r, _ = fromNetlink(netlink.Route{Type: 1, Table: 254, LinkIndex: 2, Dst: cidr, Protocol: rtProtoKernel})
	if !r.connected {
		t.Error("kernel route without next hop is not connected")
	}
}

func TestToNetlink(t *testing.T) {
	nr := Route{Dst: pfx("0.0.0.0/0"), Gw: ip("198.19.0.1"), LinkIndex: 7, MTU: 1400, OnLink: true}.toNetlink()
	if nr.Gw.String() != "198.19.0.1" || nr.Flags&rtnhFOnlink == 0 || nr.MTU != 1400 || nr.Protocol != ProtoPodexit || nr.Table != rtTableMain {
		t.Errorf("route = %+v", nr)
	}
	if ones, bits := nr.Dst.Mask.Size(); ones != 0 || bits != 32 {
		t.Errorf("dst mask /%d of %d", ones, bits)
	}
	nr = Route{Dst: pfx("::/0"), LinkIndex: 7}.toNetlink()
	if nr.Gw != nil || nr.Scope != rtScopeLink {
		t.Errorf("device route = %+v", nr)
	}
}

func TestDiff(t *testing.T) {
	gw := ip("10.42.0.1")
	cidrA := Route{Dst: pfx("10.0.0.0/8"), Gw: gw, LinkIndex: 2}
	cidrB := Route{Dst: pfx("100.64.0.0/10"), Gw: gw, LinkIndex: 2}
	ownedStale := Route{Dst: pfx("172.16.0.0/12"), Gw: gw, LinkIndex: 2, owned: true}
	foreign := Route{Dst: pfx("192.168.0.0/16"), Gw: gw, LinkIndex: 2}
	def := Route{Dst: pfx("0.0.0.0/0"), Gw: gw, LinkIndex: 2}
	def6 := Route{Dst: pfx("::/0"), Gw: ip("fe80::1"), LinkIndex: 2}
	owned := func(e Route) bool { return e.owned && !e.isDefault() }

	t.Run("converged", func(t *testing.T) {
		existing := []Route{cidrA, cidrB, foreign}
		del, add := diff(existing, []Route{cidrA, cidrB}, owned)
		if len(del) != 0 || len(add) != 0 {
			t.Errorf("del %v add %v", del, add)
		}
	})
	t.Run("stale owned deleted, foreign kept, missing added", func(t *testing.T) {
		del, add := diff([]Route{cidrA, ownedStale, foreign}, []Route{cidrA, cidrB}, owned)
		if len(del) != 1 || del[0].Dst != ownedStale.Dst || len(add) != 1 || add[0].Dst != cidrB.Dst {
			t.Errorf("del %v add %v", del, add)
		}
	})
	t.Run("changed next hop is replaced", func(t *testing.T) {
		moved := cidrA
		moved.Gw = ip("10.42.0.9")
		existing := cidrA
		existing.owned = true
		del, add := diff([]Route{existing}, []Route{moved}, owned)
		if len(del) != 1 || len(add) != 1 {
			t.Errorf("del %v add %v", del, add)
		}
	})
	t.Run("connected route of the device provides the destination", func(t *testing.T) {
		conn := Route{Dst: cidrA.Dst, LinkIndex: 2, connected: true}
		del, add := diff([]Route{conn}, []Route{cidrA}, owned)
		if len(del) != 0 || len(add) != 0 {
			t.Errorf("del %v add %v", del, add)
		}
		other := conn
		other.LinkIndex = 3
		if _, add := diff([]Route{other}, []Route{cidrA}, owned); len(add) != 1 {
			t.Error("connected route of another device provided the destination")
		}
	})
	t.Run("all defaults deleted when none is wanted", func(t *testing.T) {
		del, add := diff([]Route{def, def6, cidrA}, nil, Route.isDefault)
		if len(del) != 2 || len(add) != 0 {
			t.Errorf("del %v add %v", del, add)
		}
	})
	t.Run("tunnel default replaces the pod default", func(t *testing.T) {
		tun := Route{Dst: pfx("0.0.0.0/0"), Gw: ip("198.19.0.1"), LinkIndex: 9, MTU: 1400, OnLink: true}
		del, add := diff([]Route{def, def6, cidrA}, []Route{tun}, Route.isDefault)
		if len(del) != 2 || len(add) != 1 {
			t.Errorf("del %v add %v", del, add)
		}
		del, add = diff([]Route{tun}, []Route{tun}, Route.isDefault)
		if len(del) != 0 || len(add) != 0 {
			t.Errorf("rerun: del %v add %v", del, add)
		}
		retuned := tun
		retuned.MTU = 1300
		del, add = diff([]Route{tun}, []Route{retuned}, Route.isDefault)
		if len(del) != 1 || len(add) != 1 {
			t.Errorf("mtu change: del %v add %v", del, add)
		}
	})
}

func TestFindGateway(t *testing.T) {
	v4gw, v6gw := ip("10.42.0.1"), ip("fe80::1")
	routes := []Route{
		{Dst: pfx("10.0.0.0/8"), Gw: ip("10.42.0.7"), LinkIndex: 2},
		{Dst: pfx("0.0.0.0/0"), Gw: v4gw, LinkIndex: 2},
		{Dst: pfx("0.0.0.0/0"), Gw: ip("1.1.1.1"), LinkIndex: 5},
		{Dst: pfx("::/0"), Gw: v6gw, LinkIndex: 2},
		{Dst: pfx("::/0"), LinkIndex: 6},
	}
	if g := findGateway(routes, 2, addr.IPv4); g != v4gw {
		t.Errorf("v4 = %s, want the default route next hop", g)
	}
	if g := findGateway(routes, 2, addr.IPv6); g != v6gw {
		t.Errorf("v6 = %s", g)
	}
	if g := findGateway(routes, 6, addr.IPv6); g.IsValid() {
		t.Errorf("device route without next hop gave %s", g)
	}
	// An earlier run left only its CIDR routes.
	rerun := []Route{
		{Dst: pfx("100.64.0.0/10"), Gw: v4gw, LinkIndex: 2},
		{Dst: pfx("10.0.0.0/8"), Gw: v4gw, LinkIndex: 2},
	}
	if g := findGateway(rerun, 2, addr.IPv4); g != v4gw {
		t.Errorf("rerun = %s", g)
	}
	if g := findGateway(rerun, 2, addr.IPv6); g.IsValid() {
		t.Errorf("rerun v6 = %s", g)
	}
}

func TestCIDRRoutes(t *testing.T) {
	cidrs := []netip.Prefix{pfx("10.0.0.0/8"), pfx("fd42::/55"), pfx("10.0.0.0/8"), pfx("100.64.0.0/10")}
	got := cidrRoutes(cidrs, addr.IPv4, ip("10.42.0.1"), 3)
	if len(got) != 2 || got[0].Dst != cidrs[0] || got[1].Dst != cidrs[3] || got[0].Gw != ip("10.42.0.1") || got[0].LinkIndex != 3 {
		t.Errorf("got %+v", got)
	}
	if got := cidrRoutes(cidrs, addr.IPv6, ip("fe80::1"), 3); len(got) != 1 || got[0].Dst != cidrs[1] {
		t.Errorf("v6 got %+v", got)
	}
}

func TestIsSuppressRule(t *testing.T) {
	r := netlink.NewRule()
	r.Priority, r.Table, r.SuppressPrefixlen = 100, rtTableMain, 0
	if !isSuppressRule(*r, 100) {
		t.Error("own rule not recognised")
	}
	if isSuppressRule(*r, 101) {
		t.Error("other priority matched")
	}
	m := *r
	m.Mark = 0xca6c
	if isSuppressRule(m, 100) {
		t.Error("fwmark rule matched")
	}
	m = *r
	m.SuppressPrefixlen = -1
	if isSuppressRule(m, 100) {
		t.Error("plain main lookup matched")
	}
}

func TestReplyRoutesWithoutDefault(t *testing.T) {
	gw := ip("10.42.0.1")
	// A VPN client replaced the default route of the device: only a route with the
	// next hop of the pod network is left.
	existing := []Route{
		{Dst: pfx("10.42.0.1/32"), LinkIndex: 2},
		{Dst: pfx("172.18.0.5/32"), Gw: gw, LinkIndex: 2},
		{Dst: pfx("0.0.0.0/0"), LinkIndex: 7},
	}
	var def *Route
	got := replyRoutes(existing, nil, 2)
	for i := range got {
		if got[i].isDefault() {
			def = &got[i]
		}
	}
	if def == nil || def.Gw != gw || def.LinkIndex != 2 || def.table != ReplyTable || !def.OnLink {
		t.Fatalf("reply routes %+v, want a default route via %s on device 2", got, gw)
	}
	if n := len(got); n != 3 {
		t.Errorf("%d reply routes, want the two copies and the default", n)
	}
	// A default route of a former run is kept and not doubled.
	prev := []Route{{Dst: pfx("0.0.0.0/0"), Gw: gw, LinkIndex: 2, table: ReplyTable}}
	n := 0
	for _, r := range replyRoutes(existing, prev, 2) {
		if r.isDefault() {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d default routes with a former run, want 1", n)
	}
	// No next hop on the device, no default route.
	for _, r := range replyRoutes([]Route{{Dst: pfx("10.42.0.1/32"), LinkIndex: 2}}, nil, 2) {
		if r.isDefault() {
			t.Errorf("default route %+v without a next hop", r)
		}
	}
}
