// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package route

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/tunnel/nlutil"
)

// env is a throwaway network namespace with a handle for the test to set up and
// inspect the kernel state, next to the Router under test.
type env struct {
	t *testing.T
	h *netlink.Handle
	r *Router
}

func newEnv(t *testing.T) *env {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("create netns (needs root): %v", err)
	}
	// The new namespace lives until the last handle closes.
	if err := netns.Set(orig); err != nil {
		t.Fatal(err)
	}
	runtime.UnlockOSThread()
	_ = orig.Close()
	t.Cleanup(func() { _ = ns.Close() })

	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	r, err := NewAt(ns)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return &env{t: t, h: h, r: r}
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func ipnet(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func (e *env) addr(link netlink.Link, cidr string) {
	e.t.Helper()
	ip, n, err := net.ParseCIDR(cidr)
	e.must(err)
	n.IP = ip
	e.must(e.h.AddrAdd(link, &netlink.Addr{IPNet: n, Flags: unix.IFA_F_NODAD}))
}

// podNetwork builds what Cilium gives a pod: eth0 with host addresses and a
// default route of each family via a router address.
func (e *env) podNetwork() netlink.Link {
	e.t.Helper()
	e.must(e.h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}, PeerName: "peer0"}))
	eth0, err := e.h.LinkByName("eth0")
	e.must(err)
	peer, err := e.h.LinkByName("peer0")
	e.must(err)
	e.must(e.h.LinkSetUp(peer))
	e.must(e.h.LinkSetUp(eth0))
	e.addr(eth0, "10.42.0.5/32")
	e.addr(eth0, "fd42::5/128")
	idx := eth0.Attrs().Index
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: idx, Dst: ipnet("10.42.0.1/32"), Scope: netlink.SCOPE_LINK}))
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: idx, Gw: net.ParseIP("10.42.0.1"), Dst: ipnet("0.0.0.0/0")}))
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: idx, Gw: net.ParseIP("fe80::1"), Dst: ipnet("::/0")}))
	return eth0
}

func (e *env) dummy(name string, mtu int) netlink.Link {
	e.t.Helper()
	e.must(e.h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: mtu}}))
	l, err := e.h.LinkByName(name)
	e.must(err)
	e.must(e.h.LinkSetUp(l))
	return l
}

// routes returns the main table routes of both families as listed.
func (e *env) routes() map[string]netlink.Route {
	e.t.Helper()
	out := map[string]netlink.Route{}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rs, err := nlutil.Dump(func() ([]netlink.Route, error) { return e.h.RouteList(nil, fam) })
		e.must(err)
		for _, r := range rs {
			if r.Type != unix.RTN_UNICAST {
				continue
			}
			key := "default" + map[int]string{netlink.FAMILY_V4: "4", netlink.FAMILY_V6: "6"}[fam]
			if r.Dst != nil {
				if ones, _ := r.Dst.Mask.Size(); ones != 0 {
					key = r.Dst.String()
				}
			}
			if _, dup := out[key]; !dup || r.Protocol == ProtoPodexit {
				out[key] = r
			}
		}
	}
	return out
}

func gwOf(r netlink.Route) string {
	if r.Gw == nil {
		return ""
	}
	return r.Gw.String()
}

func cidrs(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range s {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func TestConfineClient(t *testing.T) {
	e := newEnv(t)
	eth0 := e.podNetwork()
	idx := eth0.Attrs().Index
	want := cidrs("10.43.0.0/16", "10.42.0.0/16", "fd43::/108", "fd42::/56")

	e.must(e.r.ConfineClient("eth0", want, 0))
	rs := e.routes()
	for _, k := range []string{"default4", "default6"} {
		if _, ok := rs[k]; ok {
			t.Errorf("%s survived", k)
		}
	}
	for _, c := range want {
		r, ok := rs[c.String()]
		if !ok {
			t.Errorf("no route for %s", c)
			continue
		}
		wantGw := "10.42.0.1"
		if c.Addr().Is6() {
			wantGw = "fe80::1"
		}
		if gwOf(r) != wantGw || r.LinkIndex != idx || r.Protocol != ProtoPodexit {
			t.Errorf("%s: gw %s link %d proto %d", c, gwOf(r), r.LinkIndex, r.Protocol)
		}
	}
	// The connected route to the router and a foreign route are left alone.
	if _, ok := rs["10.42.0.1/32"]; !ok {
		t.Error("connected route to the pod network gateway is gone")
	}

	before := len(e.routes())
	e.must(e.r.ConfineClient("eth0", want, 0))
	if len(e.routes()) != before {
		t.Error("rerun changed the routes")
	}

	// A default route of a tunnel, as an earlier run leaves it, is deleted as well,
	// and the gateway is found again from the CIDR routes.
	tun := e.dummy("podexit4", 1400)
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: tun.Attrs().Index, Dst: ipnet("0.0.0.0/0"), Scope: netlink.SCOPE_LINK}))
	e.must(e.r.ConfineClient("eth0", want[:2], 0))
	rs = e.routes()
	if _, ok := rs["default4"]; ok {
		t.Error("tunnel default route survived")
	}
	if _, ok := rs["fd43::/108"]; ok {
		t.Error("route of a removed CIDR survived")
	}
	if r := rs["10.43.0.0/16"]; gwOf(r) != "10.42.0.1" {
		t.Errorf("gateway after rerun = %s", gwOf(r))
	}
}

func TestConfineClientCIDRIsConnectedPrefix(t *testing.T) {
	e := newEnv(t)
	eth0 := e.podNetwork()
	e.addr(eth0, "fd42::6/64")
	// The connected route provides the CIDR, so no route with a next hop is added.
	want := cidrs("fd42::/64")

	e.must(e.r.ConfineClient("eth0", want, 0x4000))
	// A restart of the sidecar, with the default route already gone.
	e.must(e.r.ConfineClient("eth0", want, 0x4000))
}

func TestConfineClientIPv4OnlyPod(t *testing.T) {
	e := newEnv(t)
	eth0 := e.podNetwork()
	e.must(e.h.RouteDel(&netlink.Route{LinkIndex: eth0.Attrs().Index, Gw: net.ParseIP("fe80::1"), Dst: ipnet("::/0")}))
	addrs, err := nlutil.Dump(func() ([]netlink.Addr, error) { return e.h.AddrList(eth0, netlink.FAMILY_V6) })
	e.must(err)
	for _, a := range addrs {
		e.must(e.h.AddrDel(eth0, &a))
	}
	// No IPv6 address left, so the IPv6 CIDR is skipped instead of failing.
	e.must(e.r.ConfineClient("eth0", cidrs("10.43.0.0/16", "fd43::/108"), 0))
	if _, ok := e.routes()["10.43.0.0/16"]; !ok {
		t.Error("IPv4 CIDR route missing")
	}
}

func TestConfineClientNoGateway(t *testing.T) {
	// Without a default route and without CIDR routes the next hop is unknown.
	e := newEnv(t)
	eth0 := e.podNetwork()
	e.must(e.h.RouteDel(&netlink.Route{LinkIndex: eth0.Attrs().Index, Gw: net.ParseIP("10.42.0.1"), Dst: ipnet("0.0.0.0/0")}))
	err := e.r.ConfineClient("eth0", cidrs("10.43.0.0/16"), 0)
	if err == nil || !strings.Contains(err.Error(), "no ipv4 gateway") {
		t.Errorf("err = %v", err)
	}
	if err := e.r.ConfineClient("missing0", nil, 0); err == nil {
		t.Error("missing device accepted")
	}
}

// replyRoutes returns the routes of ReplyTable as listed, keyed like routes().
func (e *env) replyRoutes() map[string]netlink.Route {
	e.t.Helper()
	out := map[string]netlink.Route{}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rs, err := nlutil.Dump(func() ([]netlink.Route, error) {
			return e.h.RouteListFiltered(fam, &netlink.Route{Table: ReplyTable}, netlink.RT_FILTER_TABLE)
		})
		e.must(err)
		for _, r := range rs {
			if r.Type != unix.RTN_UNICAST {
				continue
			}
			key := "default" + map[int]string{netlink.FAMILY_V4: "4", netlink.FAMILY_V6: "6"}[fam]
			if r.Dst != nil {
				if ones, _ := r.Dst.Mask.Size(); ones != 0 {
					key = r.Dst.String()
				}
			}
			out[key] = r
		}
	}
	return out
}

func (e *env) replyRules(fam int) int {
	e.t.Helper()
	rules, err := nlutil.Dump(func() ([]netlink.Rule, error) { return e.h.RuleList(fam) })
	e.must(err)
	n := 0
	for _, ru := range rules {
		if ru.Table == ReplyTable && ru.Mark != 0 {
			n++
		}
	}
	return n
}

// The reply table keeps the routes the default routes took with them, so the
// answers to a connection from outside the cluster CIDRs find their way back.
func TestConfineClientReplyTable(t *testing.T) {
	const mark = 0x01000000
	e := newEnv(t)
	e.podNetwork()
	want := cidrs("10.43.0.0/16", "fd43::/108")

	e.must(e.r.ConfineClient("eth0", want, mark))
	rs := e.routes()
	for _, k := range []string{"default4", "default6"} {
		if _, ok := rs[k]; ok {
			t.Errorf("main %s survived", k)
		}
	}
	reply := e.replyRoutes()
	if gwOf(reply["default4"]) != "10.42.0.1" || gwOf(reply["default6"]) != "fe80::1" {
		t.Errorf("reply defaults: %q %q", gwOf(reply["default4"]), gwOf(reply["default6"]))
	}
	if _, ok := reply["10.42.0.1/32"]; !ok {
		t.Errorf("the link route to the next hop is missing: %v", reply)
	}
	if _, ok := reply["10.43.0.0/16"]; ok {
		t.Error("a route of the main table that is not the device's own was copied")
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if n := e.replyRules(fam); n != 1 {
			t.Errorf("family %d: %d reply rules", fam, n)
		}
	}

	// A rerun finds the default route in the table, since the main table lost it.
	e.must(e.r.ConfineClient("eth0", want, mark))
	reply = e.replyRoutes()
	if gwOf(reply["default4"]) != "10.42.0.1" {
		t.Errorf("reply default after a rerun: %q", gwOf(reply["default4"]))
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if n := e.replyRules(fam); n != 1 {
			t.Errorf("family %d: %d reply rules after a rerun", fam, n)
		}
	}

	// Without a mark neither table nor rule stay.
	e.must(e.r.ConfineClient("eth0", want, 0))
	if n := len(e.replyRoutes()); n != 0 {
		t.Errorf("%d reply routes without a mark", n)
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if n := e.replyRules(fam); n != 0 {
			t.Errorf("family %d: %d reply rules without a mark", fam, n)
		}
	}
}

func TestSetTunnelDefaults(t *testing.T) {
	e := newEnv(t)
	e.podNetwork()
	t4 := e.dummy("podexit4", 1400)
	t6 := e.dummy("podexit6", 1400)
	e.addr(t4, "198.18.0.5/32")
	e.addr(t6, "fd99::5/128")

	defs := []TunnelDefault{
		{Dev: "podexit4", Family: addr.IPv4, MTU: 1380},
		{Dev: "podexit6", Family: addr.IPv6, Gw: netip.MustParseAddr("fd99::1"), MTU: 1350},
	}
	e.must(e.r.SetTunnelDefaults(defs))
	rs := e.routes()
	if r := rs["default4"]; r.LinkIndex != t4.Attrs().Index || r.MTU != 1380 || r.Gw != nil {
		t.Errorf("default4 = %+v", r)
	}
	if r := rs["default6"]; r.LinkIndex != t6.Attrs().Index || r.MTU != 1350 || gwOf(r) != "fd99::1" || r.Flags&unix.RTNH_F_ONLINK == 0 {
		t.Errorf("default6 = %+v", r)
	}
	n4, n6 := len(e.defaults(netlink.FAMILY_V4)), len(e.defaults(netlink.FAMILY_V6))
	if n4 != 1 || n6 != 1 {
		t.Errorf("%d IPv4 and %d IPv6 default routes, want one each", n4, n6)
	}

	e.must(e.r.SetTunnelDefaults(defs))
	if len(e.defaults(netlink.FAMILY_V4)) != 1 || len(e.defaults(netlink.FAMILY_V6)) != 1 {
		t.Error("rerun duplicated a default route")
	}

	// A new MTU and a dropped family.
	defs[0].MTU = 1300
	e.must(e.r.SetTunnelDefaults(defs[:1]))
	rs = e.routes()
	if rs["default4"].MTU != 1300 {
		t.Errorf("MTU = %d", rs["default4"].MTU)
	}
	if _, ok := rs["default6"]; ok {
		t.Error("IPv6 default route stays for a family that is not routed")
	}

	if err := e.r.SetTunnelDefaults([]TunnelDefault{{Dev: "podexit4", Family: addr.IPv4, Gw: netip.MustParseAddr("fd99::1")}}); err == nil {
		t.Error("next hop of the wrong family accepted")
	}
	if err := e.r.SetTunnelDefaults([]TunnelDefault{{Dev: "nope0", Family: addr.IPv4}}); err == nil {
		t.Error("missing device accepted")
	}
}

func (e *env) defaults(fam int) []netlink.Route {
	e.t.Helper()
	rs, err := nlutil.Dump(func() ([]netlink.Route, error) { return e.h.RouteList(nil, fam) })
	e.must(err)
	var out []netlink.Route
	for _, r := range rs {
		if r.Type == unix.RTN_UNICAST && (r.Dst == nil || func() bool { o, _ := r.Dst.Mask.Size(); return o == 0 }()) {
			out = append(out, r)
		}
	}
	return out
}

// vpn adds what a wg-quick style VPN client leaves in the gateway netns: a
// default route in its own table and the fwmark rule that selects it.
func (e *env) vpn() netlink.Link {
	e.t.Helper()
	wg := e.dummy("wg0", 1420)
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		dst := ipnet("0.0.0.0/0")
		if fam == netlink.FAMILY_V6 {
			dst = ipnet("::/0")
		}
		e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: wg.Attrs().Index, Dst: dst, Table: 51820, Scope: netlink.SCOPE_LINK}))
		ru := netlink.NewRule()
		ru.Family = fam
		ru.Mark = 0xca6c
		ru.Invert = true
		ru.Table = 51820
		ru.Priority = 32765
		e.must(e.h.RuleAdd(ru))
	}
	return wg
}

func TestReconcileGateway(t *testing.T) {
	e := newEnv(t)
	eth0 := e.podNetwork()
	e.vpn()
	local := cidrs("10.0.0.0/8", "fd42::/55")
	cfg := GatewayConfig{Device: "eth0", LocalCIDRs: local, Suppress: true}

	e.must(e.r.ReconcileGateway(cfg))
	rs := e.routes()
	if r := rs["10.0.0.0/8"]; gwOf(r) != "10.42.0.1" || r.LinkIndex != eth0.Attrs().Index {
		t.Errorf("10.0.0.0/8 = %+v", r)
	}
	if r := rs["fd42::/55"]; gwOf(r) != "fe80::1" {
		t.Errorf("fd42::/55 = %+v", r)
	}
	if _, ok := rs["default4"]; !ok {
		t.Error("gateway deleted the default route of the pod network")
	}
	countRules := func(fam int) (n int) {
		rules, err := nlutil.Dump(func() ([]netlink.Rule, error) { return e.h.RuleList(fam) })
		e.must(err)
		for _, ru := range rules {
			if isSuppressRule(ru, DefaultRulePriority) {
				n++
			}
		}
		return n
	}
	if countRules(netlink.FAMILY_V4) != 1 || countRules(netlink.FAMILY_V6) != 1 {
		t.Error("suppress rule missing")
	}

	// Rerun: nothing duplicates.
	e.must(e.r.ReconcileGateway(cfg))
	if countRules(netlink.FAMILY_V4) != 1 || countRules(netlink.FAMILY_V6) != 1 {
		t.Error("rerun duplicated the rule")
	}

	// 100.64.0.0/10 is not local: the suppress rule sends it into the VPN table.
	api := netip.MustParseAddr("100.64.7.7")
	err := e.r.CheckRoutesVia("eth0", api)
	if err == nil || !strings.Contains(err.Error(), "wg0") {
		t.Errorf("CheckRoutesVia without the CIDR: %v", err)
	}
	cfg.LocalCIDRs = append(cfg.LocalCIDRs, netip.MustParsePrefix("100.64.0.0/10"))
	e.must(e.r.ReconcileGateway(cfg))
	if err := e.r.CheckRoutesVia("eth0", api); err != nil {
		t.Errorf("CheckRoutesVia with the CIDR: %v", err)
	}
	// Internet traffic still goes to the VPN.
	if err := e.r.CheckRoutesVia("eth0", netip.MustParseAddr("93.184.216.34")); err == nil {
		t.Error("public address routes via eth0 despite the rule")
	}

	// An egress CIDR is routed like a local one, and leaves with its entry.
	cfg.EgressCIDRs = cidrs("169.254.20.10/32")
	e.must(e.r.ReconcileGateway(cfg))
	if r := e.routes()["169.254.20.10/32"]; gwOf(r) != "10.42.0.1" {
		t.Errorf("egress route = %+v", r)
	}
	cfg.EgressCIDRs = nil
	e.must(e.r.ReconcileGateway(cfg))
	if _, ok := e.routes()["169.254.20.10/32"]; ok {
		t.Error("route of a removed egress CIDR survived")
	}

	// Dropping a CIDR removes its route, and the pod default route is the
	// discovery source on every run even with Suppress off.
	cfg.LocalCIDRs, cfg.Suppress = local[:1], false
	e.must(e.r.ReconcileGateway(cfg))
	rs = e.routes()
	if _, ok := rs["100.64.0.0/10"]; ok {
		t.Error("route of a removed local CIDR survived")
	}
	if _, ok := rs["10.0.0.0/8"]; !ok {
		t.Error("kept CIDR lost its route")
	}
	if countRules(netlink.FAMILY_V4) != 0 || countRules(netlink.FAMILY_V6) != 0 {
		t.Error("suppress rule survived Suppress=false")
	}

	// Back on, then off for one family only.
	cfg.Suppress = true
	e.must(e.r.ReconcileGateway(cfg))
	if countRules(netlink.FAMILY_V4) != 1 || countRules(netlink.FAMILY_V6) != 1 {
		t.Error("suppress rule not reinstalled")
	}
	cfg.Suppress, cfg.Families = false, []addr.Family{addr.IPv4}
	e.must(e.r.ReconcileGateway(cfg))
	if countRules(netlink.FAMILY_V4) != 0 || countRules(netlink.FAMILY_V6) != 1 {
		t.Error("Families did not limit the removal")
	}
}

// A VPN client that replaced the default route of eth0 before the gateway started leaves
// no default route to copy. The reply table still gets one, from a route with the next hop.
func TestReconcileGatewayReplyTableAfterDefaultReplaced(t *testing.T) {
	const mark = 0x01000000
	e := newEnv(t)
	eth0 := e.podNetwork()
	wg := e.dummy("wg0", 1420)
	idx := eth0.Attrs().Index
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: idx, Gw: net.ParseIP("10.42.0.1"), Dst: ipnet("172.18.0.5/32")}))
	e.must(e.h.RouteDel(&netlink.Route{LinkIndex: idx, Gw: net.ParseIP("10.42.0.1"), Dst: ipnet("0.0.0.0/0")}))
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: wg.Attrs().Index, Dst: ipnet("0.0.0.0/0"), Scope: netlink.SCOPE_LINK}))
	cfg := GatewayConfig{Device: "eth0", LocalCIDRs: cidrs("10.0.0.0/8"), Suppress: true, ReplyMark: mark, Families: []addr.Family{addr.IPv4}}

	e.must(e.r.ReconcileGateway(cfg))
	if gw := gwOf(e.replyRoutes()["default4"]); gw != "10.42.0.1" {
		t.Errorf("reply default = %q, want 10.42.0.1", gw)
	}
	e.must(e.r.ReconcileGateway(cfg))
	if gw := gwOf(e.replyRoutes()["default4"]); gw != "10.42.0.1" {
		t.Errorf("reply default after a rerun = %q", gw)
	}
}

// The reply rule sits above the suppress rule, so the answers to a connection that
// arrived on eth0 find the pod network default route that the suppress rule ignores.
func TestReconcileGatewayReplyTable(t *testing.T) {
	const mark = 0x01000000
	e := newEnv(t)
	e.podNetwork()
	e.vpn()
	cfg := GatewayConfig{Device: "eth0", LocalCIDRs: cidrs("10.0.0.0/8"), Suppress: true, ReplyMark: mark}

	e.must(e.r.ReconcileGateway(cfg))
	reply := e.replyRoutes()
	if gwOf(reply["default4"]) != "10.42.0.1" || gwOf(reply["default6"]) != "fe80::1" {
		t.Errorf("reply defaults: %q %q", gwOf(reply["default4"]), gwOf(reply["default6"]))
	}
	if _, ok := reply["10.0.0.0/8"]; ok {
		t.Error("a local CIDR route was copied into the reply table")
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := nlutil.Dump(func() ([]netlink.Rule, error) { return e.h.RuleList(fam) })
		e.must(err)
		var reply, suppress = -1, -1
		for _, ru := range rules {
			switch {
			case isReplyRule(ru, mark):
				reply = ru.Priority
			case isSuppressRule(ru, DefaultRulePriority):
				suppress = ru.Priority
			}
		}
		if reply < 0 || suppress < 0 || reply >= suppress {
			t.Errorf("family %d: reply rule priority %d, suppress rule priority %d, want the reply rule first", fam, reply, suppress)
		}
	}
	// The route to the pod network gateway of the reply table survives a rerun.
	e.must(e.r.ReconcileGateway(cfg))
	if gwOf(e.replyRoutes()["default4"]) != "10.42.0.1" {
		t.Error("reply default is gone after a rerun")
	}

	cfg.ReplyMark = 0
	e.must(e.r.ReconcileGateway(cfg))
	if n := len(e.replyRoutes()); n != 0 {
		t.Errorf("%d reply routes without a mark", n)
	}
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if n := e.replyRules(fam); n != 0 {
			t.Errorf("family %d: %d reply rules without a mark", fam, n)
		}
	}
}

func TestReconcileGatewayDirectExit(t *testing.T) {
	e := newEnv(t)
	e.podNetwork()
	e.must(e.r.ReconcileGateway(GatewayConfig{Device: "eth0", LocalCIDRs: cidrs("10.0.0.0/8")}))
	rules, err := nlutil.Dump(func() ([]netlink.Rule, error) { return e.h.RuleList(netlink.FAMILY_V4) })
	e.must(err)
	for _, ru := range rules {
		if ru.SuppressPrefixlen == 0 {
			t.Error("suppress rule installed without Suppress")
		}
	}
	if err := e.r.CheckRoutesVia("eth0", netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Errorf("direct exit: %v", err)
	}
	if err := e.r.CheckRoutesVia("nope0", netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Error("missing device accepted")
	}
}

func TestFlushConntrack(t *testing.T) {
	e := newEnv(t)
	flow := func(src, dst string, sport, dport uint16) *netlink.ConntrackFlow {
		return &netlink.ConntrackFlow{
			FamilyType: unix.AF_INET,
			Forward:    netlink.IPTuple{SrcIP: net.ParseIP(src).To4(), DstIP: net.ParseIP(dst).To4(), SrcPort: sport, DstPort: dport, Protocol: unix.IPPROTO_UDP},
			Reverse:    netlink.IPTuple{SrcIP: net.ParseIP(dst).To4(), DstIP: net.ParseIP(src).To4(), SrcPort: dport, DstPort: sport, Protocol: unix.IPPROTO_UDP},
			TimeOut:    300,
		}
	}
	flows := []*netlink.ConntrackFlow{
		flow("198.18.0.5", "1.1.1.1", 40000, 53),   // original source
		flow("1.1.1.1", "198.18.0.5", 53, 40001),   // original destination
		flow("198.18.0.6", "1.1.1.1", 40002, 53),   // another pod
		flow("198.18.0.7", "198.18.0.5", 1000, 53), // destination again
	}
	// Reply direction match: a forwarded connection whose DNAT target is the address.
	nat := flow("10.9.9.9", "10.9.9.10", 1, 2)
	nat.Reverse.SrcIP = net.ParseIP("198.18.0.5").To4()
	flows = append(flows, nat)
	for _, f := range flows {
		if err := e.h.ConntrackCreate(netlink.ConntrackTable, netlink.FAMILY_V4, f); err != nil {
			if errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("no conntrack in this kernel: %v", err)
			}
			t.Fatal(err)
		}
	}
	n, err := e.r.FlushConntrack(netip.MustParseAddr("198.18.0.5"))
	e.must(err)
	if n != 4 {
		t.Errorf("deleted %d entries, want 4", n)
	}
	left, err := nlutil.Dump(func() ([]*netlink.ConntrackFlow, error) {
		return e.h.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
	})
	e.must(err)
	if len(left) != 1 || left[0].Forward.SrcIP.String() != "198.18.0.6" {
		t.Errorf("left %v", left)
	}
	n, err = e.r.FlushConntrack(netip.MustParseAddr("198.18.0.5"))
	if err != nil || n != 0 {
		t.Errorf("second flush = %d, %v", n, err)
	}
	if _, err := e.r.FlushConntrack(netip.Addr{}); err == nil {
		t.Error("invalid address accepted")
	}
}
