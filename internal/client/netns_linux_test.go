// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/api"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/iptun"
	"github.com/Ruakij/podexit/internal/tunnel/nstest"
	"github.com/Ruakij/podexit/internal/tunnel/vxlan"
)

// The lab has a gateway stand-in, the client under test and a foreign pod on one
// segment. The stand-in answers the control protocol and builds the gateway end
// of the tunnel with the real driver.
var (
	gwTunnel = map[addr.Family]netip.Addr{addr.IPv4: netip.MustParseAddr("198.19.0.1"), addr.IPv6: netip.MustParseAddr("fd98::1")}
	clTunnel = map[addr.Family]netip.Addr{addr.IPv4: netip.MustParseAddr("198.18.0.2"), addr.IPv6: netip.MustParseAddr("fd98::2")}
	// internet is a destination outside the cluster, once on the gateway behind the
	// tunnel and once on the foreign pod behind eth0.
	internet = map[addr.Family]netip.Addr{addr.IPv4: netip.MustParseAddr("203.0.113.9"), addr.IPv6: netip.MustParseAddr("2001:db8::9")}
)

const echoPort = 7777

// standInNonce is the nonce of the stand-in gateway.
const standInNonce = "00112233445566778899aabbccddeeff"

type rig struct {
	t   *testing.T
	lab *nstest.Lab
	c   nstest.Case
	gw  tunnel.Driver
	srv *control.Server

	mu       sync.Mutex
	instance string
	down     bool
	families []addr.Family
	hellos   int
	echos    int
	// lockAtFirstHello says whether the leak lock existed when the first hello arrived.
	lockAtFirstHello *bool

	gwEcho, fgnEcho map[addr.Family]*nstest.Echo
	readyFile       string
	cancel          context.CancelFunc
	done            chan error
}

func (r *rig) outerV4() bool { return r.c.Outer == addr.IPv4 }

func (r *rig) hasFamily(f addr.Family) bool {
	for _, x := range r.c.Families {
		if x == f {
			return true
		}
	}
	return false
}

func newRig(t *testing.T, c nstest.Case) *rig {
	t.Helper()
	lab := nstest.NewLab(t)
	r := &rig{t: t, lab: lab, c: c, instance: "instance-1", families: c.Families, readyFile: filepath.Join(t.TempDir(), "ready")}
	r.buildGateway()
	r.addInternet()
	return r
}

func must(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func (r *rig) tunnelConfig() tunnel.Config {
	return tunnel.Config{
		OuterFamily: r.c.Outer, Families: r.c.Families,
		FOUPortIPv4: tunnel.DefaultFOUPortIPv4, FOUPortIPv6: tunnel.DefaultFOUPortIPv6,
		GUEPort: tunnel.DefaultGUEPort, VXLANPort: tunnel.DefaultVXLANPort,
		// A VNI other than the default shows that the client takes it from the reply.
		VXLANID: 77,
	}
}

func (r *rig) peer(pod netip.Addr, tun map[addr.Family]netip.Addr) tunnel.Peer {
	p := tunnel.Peer{PodIP: pod}
	if r.hasFamily(addr.IPv4) {
		p.IPv4 = tun[addr.IPv4]
	}
	if r.hasFamily(addr.IPv6) {
		p.IPv6 = tun[addr.IPv6]
	}
	return p
}

func newDriver(name string, ns netns.NsHandle) (tunnel.Driver, error) {
	if name == tunnel.VXLAN {
		return vxlan.New(ns)
	}
	return iptun.New(name, ns)
}

func (r *rig) buildGateway() {
	t, lab := r.t, r.lab
	gw, err := newDriver(r.c.Driver, lab.G.Fd)
	must(t, "gateway driver", err)
	r.gw = gw
	t.Cleanup(func() {
		if c, ok := gw.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	})
	cfg := r.tunnelConfig()
	over, err := tunnel.OverheadOf(r.c.Driver, r.c.Outer)
	must(t, "overhead", err)
	self := r.peer(lab.Pod(lab.G, r.outerV4()), gwTunnel)
	must(t, "SetupGateway", gw.SetupGateway(tunnel.GatewayConfig{Config: cfg, Self: self, MTU: nstest.LinkMTU - over}))
	must(t, "AddPeer", gw.AddPeer(r.peer(lab.Pod(lab.C, r.outerV4()), clTunnel)))

	srv, err := control.NewServer(control.ServerConfig{InstanceID: "stand-in", Rate: 1000, Burst: 1000}, r)
	must(t, "control server", err)
	var listen []netip.AddrPort
	for _, a := range []netip.Addr{self.PodIP, self.IPv4, self.IPv6} {
		if a.IsValid() {
			listen = append(listen, netip.AddrPortFrom(a, api.ControlPort))
		}
	}
	lab.G.Do(t, func() { must(t, "listen", srv.SetListen(listen)) })
	r.srv = srv
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// addInternet puts the destination outside the cluster on the gateway and on
// the foreign pod, with an echo listener on each.
func (r *rig) addInternet() {
	t, lab := r.t, r.lab
	r.gwEcho, r.fgnEcho = map[addr.Family]*nstest.Echo{}, map[addr.Family]*nstest.Echo{}
	lo, err := lab.G.H.LinkByName("lo")
	must(t, "gateway lo", err)
	must(t, "gateway lo up", lab.G.H.LinkSetUp(lo))
	eth, err := lab.X.H.LinkByName("eth0")
	must(t, "foreign eth0", err)
	for _, f := range []addr.Family{addr.IPv4, addr.IPv6} {
		a := internet[f]
		mk := func() *netlink.Addr {
			return &netlink.Addr{IPNet: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}, Flags: unix.IFA_F_NODAD}
		}
		must(t, "internet on the gateway", lab.G.H.AddrAdd(lo, mk()))
		must(t, "internet on the foreign pod", lab.X.H.AddrAdd(eth, mk()))
		r.gwEcho[f] = lab.G.StartEcho(t, a, echoPort)
		r.fgnEcho[f] = lab.X.StartEcho(t, a, echoPort)
	}
}

func (r *rig) lockExists() bool {
	conn, err := nftables.New(nftables.WithNetNSFd(int(r.lab.C.Fd)))
	if err != nil {
		return false
	}
	defer func() { _ = conn.CloseLasting() }()
	ts, err := conn.ListTables()
	if err != nil {
		return false
	}
	for _, tb := range ts {
		if tb.Name == nft.ClientTable && tb.Family == nftables.TableFamilyINet {
			return true
		}
	}
	return false
}

func (r *rig) HandleHello(_ netip.Addr, _ *api.Hello) *api.HelloReply {
	r.mu.Lock()
	r.hellos++
	first := r.hellos == 1
	down, inst, fams := r.down, r.instance, r.families
	r.mu.Unlock()
	if first {
		v := r.lockExists()
		r.mu.Lock()
		r.lockAtFirstHello = &v
		r.mu.Unlock()
	}
	if down {
		return nil
	}
	cfg := r.tunnelConfig()
	over, _ := tunnel.OverheadOf(r.c.Driver, r.c.Outer)
	rep := &api.HelloReply{
		Status:         api.StatusOK,
		Driver:         r.c.Driver,
		Outer:          r.c.Outer,
		Families:       fams,
		MTU:            nstest.LinkMTU - over,
		GatewayVersion: "stand-in",
		InstanceID:     inst,
		ParamsDigest:   inst,
		Nonce:          standInNonce,
	}
	if r.c.Driver == tunnel.VXLAN {
		rep.VXLANID = cfg.VXLANID
	}
	for _, p := range tunnel.PortsFor(r.c.Driver, cfg) {
		if p.Family != 0 && !contains(fams, p.Family) {
			continue
		}
		rep.Ports = append(rep.Ports, api.Port{Family: p.Family, Proto: p.Proto, Number: p.Number})
	}
	if contains(fams, addr.IPv4) {
		rep.Pod.IPv4, rep.Gateway.IPv4 = clTunnel[addr.IPv4], gwTunnel[addr.IPv4]
	}
	if contains(fams, addr.IPv6) {
		rep.Pod.IPv6, rep.Gateway.IPv6 = clTunnel[addr.IPv6], gwTunnel[addr.IPv6]
	}
	return rep
}

func (r *rig) HandleEcho(_ netip.Addr, _ *api.Echo) *api.EchoReply {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.echos++
	if r.down {
		return nil
	}
	return &api.EchoReply{InstanceID: r.instance, ParamsDigest: r.instance, Nonce: standInNonce, Families: r.families}
}

func contains(fs []addr.Family, f addr.Family) bool {
	for _, x := range fs {
		if x == f {
			return true
		}
	}
	return false
}

func (r *rig) counts() (hellos, echos int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hellos, r.echos
}

func (r *rig) set(f func(r *rig)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(r)
}

// start runs the client on a thread that lives in the client namespace and ends
// with the client, so no other goroutine ever runs there.
func (r *rig) start() {
	t, lab := r.t, r.lab
	cfg := &config.ResolvedClient{
		Flags: config.Client{ClientArgs: config.ClientArgs{GatewayName: "gateway.lab", KeepaliveMisses: 2}},
		ResolvedClientArgs: config.ResolvedClientArgs{
			DNSKubernetes: []netip.Addr{netip.MustParseAddr("10.199.0.254")},
			LocalCIDRs:    []netip.Prefix{netip.MustParsePrefix("10.199.0.0/24"), netip.MustParsePrefix("fd99::/64")},
		},
		Version: "netns-test",
	}
	// A pod has default routes through eth0, which the client confines.
	eth, err := lab.C.H.LinkByName("eth0")
	must(t, "client eth0", err)
	for _, gw := range []netip.Addr{lab.Pod(lab.G, true), lab.Pod(lab.G, false)} {
		zero := net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		if gw.Is6() {
			zero = net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		}
		must(t, "default route of the pod", lab.C.H.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: &zero, Gw: gw.AsSlice()}))
	}
	h, err := newHostAt(lab.C.Fd, func(name string) (tunnel.Driver, error) { return newDriver(name, lab.C.Fd) })
	must(t, "client host", err)
	d := newDeps(h)
	d.readyFile = r.readyFile
	d.interval = 200 * time.Millisecond
	d.retryMin, d.retryMax = 100*time.Millisecond, 500*time.Millisecond
	d.helloOpts = []control.Option{control.WithTimeout(300 * time.Millisecond), control.WithRetries(0)}
	gwPod := lab.Pod(lab.G, r.outerV4())
	d.resolve = func(context.Context, string, []netip.Addr) ([]netip.Addr, error) { return []netip.Addr{gwPod}, nil }
	d.echo = func(ctx context.Context, gw, self netip.Addr, seq uint64, nonce, instanceID string) (*api.EchoReply, error) {
		return control.Echo(ctx, netip.AddrPortFrom(gw, api.ControlPort), seq,
			control.WithLocalAddr(self), control.WithNonce(nonce, instanceID), control.WithTimeout(300*time.Millisecond), control.WithRetries(0))
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.done = make(chan error, 1)
	go func() {
		// The thread is never unlocked, so it ends with the goroutine.
		runtime.LockOSThread()
		if err := netns.Set(lab.C.Fd); err != nil {
			r.done <- err
			return
		}
		defer h.Close()
		r.done <- run(ctx, cfg, d)
	}()
	t.Cleanup(func() { _ = r.stop() })
}

func (r *rig) stop() error {
	r.cancel()
	select {
	case err := <-r.done:
		r.done <- err
		return err
	case <-time.After(10 * time.Second):
		r.t.Error("the client did not stop")
		return nil
	}
}

func (r *rig) ready() bool {
	select {
	case err := <-r.done:
		r.done <- err
		r.t.Fatalf("the client ended early: %v", err)
	default:
	}
	return probeFile(r.readyFile) == nil
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *rig) podAddr(f addr.Family) netip.Addr {
	return r.lab.Pod(r.lab.C, f == addr.IPv4)
}

// leaks tries to reach the foreign pod behind eth0 although a route says it is
// there, and returns what the foreign pod received.
func (r *rig) leaks(f addr.Family) int {
	t, c := r.t, r.lab.C
	a := internet[f]
	eth, err := c.H.LinkByName("eth0")
	must(t, "client eth0", err)
	must(t, "route to the foreign pod", c.H.RouteReplace(&netlink.Route{
		LinkIndex: eth.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())},
	}))
	// The route would also catch the tunnel traffic of later checks.
	defer func() {
		_ = c.H.RouteDel(&netlink.Route{LinkIndex: eth.Attrs().Index, Scope: netlink.SCOPE_LINK,
			Dst: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}})
	}()
	err = c.Probe(t, r.podAddr(f), a, echoPort, 32)
	if !errors.Is(err, unix.EPERM) {
		t.Errorf("%s via eth0: %v, want EPERM from the leak lock", f, err)
	}
	time.Sleep(200 * time.Millisecond)
	return r.fgnEcho[f].Count(strings.Repeat("p", 16))
}

func (r *rig) defaultRoutes(f addr.Family) []netlink.Route {
	fam := netlink.FAMILY_V4
	if f == addr.IPv6 {
		fam = netlink.FAMILY_V6
	}
	rs, err := r.lab.C.H.RouteList(nil, fam)
	must(r.t, "list routes", err)
	var out []netlink.Route
	for _, x := range rs {
		if x.Dst == nil {
			out = append(out, x)
			continue
		}
		if ones, _ := x.Dst.Mask.Size(); ones == 0 {
			out = append(out, x)
		}
	}
	return out
}

func (r *rig) viaTunnel(f addr.Family) error {
	return r.lab.C.Probe(r.t, clTunnel[f], internet[f], echoPort, 32)
}

var netnsCases = []nstest.Case{
	{Driver: tunnel.FOU, Outer: addr.IPv4, Families: []addr.Family{addr.IPv4, addr.IPv6}},
	{Driver: tunnel.FOU, Outer: addr.IPv6, Families: []addr.Family{addr.IPv4}},
	{Driver: tunnel.GUE, Outer: addr.IPv6, Families: []addr.Family{addr.IPv4, addr.IPv6}},
	{Driver: tunnel.IPIP, Outer: addr.IPv4, Families: []addr.Family{addr.IPv4, addr.IPv6}},
	{Driver: tunnel.VXLAN, Outer: addr.IPv4, Families: []addr.Family{addr.IPv4, addr.IPv6}},
}

func TestNetnsClient(t *testing.T) {
	for _, c := range netnsCases {
		t.Run(c.String(), func(t *testing.T) {
			r := newRig(t, c)
			r.start()
			eventually(t, "the client to be ready", r.ready)

			if v := r.lockAtFirstHello; v == nil || !*v {
				t.Error("the leak lock did not exist when the first hello arrived")
			}
			for _, f := range c.Families {
				if err := r.viaTunnel(f); err != nil {
					t.Errorf("%s through the tunnel: %v", f, err)
				}
				if len(r.defaultRoutes(f)) == 0 {
					t.Errorf("no %s default route", f)
				}
			}
			for _, f := range c.Families {
				if n := r.leaks(f); n != 0 {
					t.Errorf("%s: %d datagrams left through eth0", f, n)
				}
			}

			// The gateway stops answering. The lock and the routes stay and nothing leaks.
			routes := map[addr.Family]int{}
			for _, f := range c.Families {
				routes[f] = len(r.defaultRoutes(f))
			}
			r.set(func(r *rig) { r.down = true })
			h0, _ := r.counts()
			eventually(t, "hellos into the void", func() bool { h, _ := r.counts(); return h >= h0+3 })
			if !r.lockExists() {
				t.Error("the lock went away while the gateway was down")
			}
			if !r.ready() {
				t.Error("the ready mark of a running pod went away")
			}
			for _, f := range c.Families {
				if got := len(r.defaultRoutes(f)); got != routes[f] {
					t.Errorf("%s default routes while down: %d, want %d", f, got, routes[f])
				}
				if n := r.leaks(f); n != 0 {
					t.Errorf("%s: %d datagrams left through eth0 while the gateway was down", f, n)
				}
			}

			// The gateway is back as a new instance. The client says hello again and the tunnel works.
			r.set(func(r *rig) { r.down = false; r.instance = "instance-2" })
			h1, e1 := r.counts()
			eventually(t, "keepalive of the new instance", func() bool { _, e := r.counts(); return e >= e1+3 })
			if h, _ := r.counts(); h <= h1 {
				t.Error("no hello after the gateway came back as a new instance")
			}
			for _, f := range c.Families {
				if err := r.viaTunnel(f); err != nil {
					t.Errorf("%s through the tunnel after the recovery: %v", f, err)
				}
			}

			if err := r.stop(); err != nil {
				t.Errorf("run = %v", err)
			}
			if !r.lockExists() {
				t.Error("the lock is gone after SIGTERM")
			}
		})
	}
}

// TestNetnsWithdrawnFamily checks that a family the gateway withdraws has no
// default route and stays locked.
func TestNetnsWithdrawnFamily(t *testing.T) {
	c := nstest.Case{Driver: tunnel.FOU, Outer: addr.IPv4, Families: []addr.Family{addr.IPv4, addr.IPv6}}
	r := newRig(t, c)
	r.set(func(r *rig) { r.families = []addr.Family{addr.IPv4} })
	r.start()
	eventually(t, "the client to be ready", r.ready)

	if len(r.defaultRoutes(addr.IPv4)) == 0 {
		t.Error("no IPv4 default route")
	}
	if rs := r.defaultRoutes(addr.IPv6); len(rs) != 0 {
		t.Errorf("IPv6 default routes although the gateway withdrew IPv6: %v", rs)
	}
	if err := r.viaTunnel(addr.IPv4); err != nil {
		t.Errorf("IPv4 through the tunnel: %v", err)
	}
	if n := r.leaks(addr.IPv6); n != 0 {
		t.Errorf("%d IPv6 datagrams left through eth0", n)
	}
	if n := r.leaks(addr.IPv4); n != 0 {
		t.Errorf("%d IPv4 datagrams left through eth0", n)
	}
}

// TestNetnsLeakCheckSeesLeaks is the control of the leak checks: without the
// lock the same datagram reaches the foreign pod.
func TestNetnsLeakCheckSeesLeaks(t *testing.T) {
	c := nstest.Case{Driver: tunnel.FOU, Outer: addr.IPv4, Families: []addr.Family{addr.IPv4}}
	r := newRig(t, c)
	r.start()
	eventually(t, "the client to be ready", r.ready)

	conn, err := nftables.New(nftables.WithNetNSFd(int(r.lab.C.Fd)))
	must(t, "nftables", err)
	defer func() { _ = conn.CloseLasting() }()
	conn.DelTable(&nftables.Table{Name: nft.ClientTable, Family: nftables.TableFamilyINet})
	must(t, "remove the lock", conn.Flush())

	eth, err := r.lab.C.H.LinkByName("eth0")
	must(t, "client eth0", err)
	a := internet[addr.IPv4]
	must(t, "route to the foreign pod", r.lab.C.H.RouteReplace(&netlink.Route{
		LinkIndex: eth.Attrs().Index, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)},
	}))
	if err := r.lab.C.Probe(t, r.podAddr(addr.IPv4), a, echoPort, 32); err != nil {
		t.Fatalf("without the lock the datagram does not arrive either: %v", err)
	}
	if r.fgnEcho[addr.IPv4].Count(strings.Repeat("p", 16)) == 0 {
		t.Error("the foreign pod saw nothing")
	}
}
