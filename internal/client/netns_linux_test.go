// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/iptun"
	"github.com/Ruakij/podexit/internal/tunnel/nstest"
	"github.com/Ruakij/podexit/internal/tunnel/vxlan"
)

// The lab has a gateway stand-in, the client under test and a foreign pod on one
// segment. The stand-in serves the control endpoint and builds the gateway end of
// the tunnel with the real driver. The cluster IP of the gateway Service is the
// gateway pod IP, since the lab has no Service.
var (
	podCIDR = netip.MustParsePrefix("10.199.0.0/24")
	// internet is a destination outside the cluster, once on the gateway behind the
	// tunnel and once on the foreign pod behind eth0.
	internet = map[addr.Family]netip.Addr{addr.IPv4: netip.MustParseAddr("203.0.113.9"), addr.IPv6: netip.MustParseAddr("2001:db8::9")}
)

const echoPort = 7777

type rig struct {
	t   *testing.T
	lab *nstest.Lab
	c   nstest.Case
	gw  tunnel.Driver
	// ad holds the addressing of the lab, gwTun and clTun the tunnel addresses.
	ad         addr.Config
	gwTun      map[addr.Family]netip.Addr
	clTun      map[addr.Family]netip.Addr
	static     map[addr.Family]netip.Addr
	clFamilies []addr.Family

	mu      sync.Mutex
	down    bool
	fetches int
	// lockAtFirstFetch says whether the leak lock existed when the first fetch arrived.
	lockAtFirstFetch *bool

	gwEcho, fgnEcho map[addr.Family]*nstest.Echo
	// hop is the namespace the default routes of eth0 point at, the gateway stand-in
	// when nil.
	hop       *nstest.NS
	readyFile string
	cancel    context.CancelFunc
	done      chan error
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
	r := &rig{t: t, lab: lab, c: c, clFamilies: c.Families, readyFile: filepath.Join(t.TempDir(), "ready"),
		gwTun: map[addr.Family]netip.Addr{}, clTun: map[addr.Family]netip.Addr{}, static: map[addr.Family]netip.Addr{}}
	ad, err := addr.New(podCIDR, netip.MustParsePrefix("198.18.0.0/23"), netip.MustParsePrefix("fd98::/64"))
	must(t, "addressing", err)
	r.ad = ad
	for _, f := range addr.Families {
		r.gwTun[f] = ad.Gateway(f)
		pod := lab.Pod(lab.C, c.Outer == addr.IPv4)
		a, err := ad.PodTunnel(pod, f, netip.Addr{})
		must(t, "tunnel address", err)
		if !a.IsValid() {
			// An IPv6 only pod has no derived IPv4 address.
			a, _, _ = ad.StaticRange(f)
			r.static[f] = a
		}
		r.clTun[f] = a
	}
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
		// A VNI other than the default shows that the client takes it from its arguments.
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
	self := r.peer(lab.Pod(lab.G, r.outerV4()), r.gwTun)
	must(t, "SetupGateway", gw.SetupGateway(tunnel.GatewayConfig{Config: cfg, Self: self, MTU: nstest.LinkMTU - over}))
	must(t, "AddPeer", gw.AddPeer(r.peer(lab.Pod(lab.C, r.outerV4()), r.clTun)))
	// The stand-in for the DNS forwarder the client queries to prove the tunnel.
	for _, f := range r.c.Families {
		lab.G.StartEcho(t, r.gwTun[f], 53)
	}

	srv := control.NewServer(r.provide)
	var ln net.Listener
	lab.G.Do(t, func() {
		ln, err = control.Listen(net.JoinHostPort(self.PodIP.String(), strconv.Itoa(control.Port)))
	})
	must(t, "listen", err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx, ln); close(done) }()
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

// provide is the answer of the stand-in gateway.
func (r *rig) provide() (control.Config, bool) {
	r.mu.Lock()
	r.fetches++
	first := r.fetches == 1
	down := r.down
	r.mu.Unlock()
	if first {
		v := r.lockExists()
		r.mu.Lock()
		r.lockAtFirstFetch = &v
		r.mu.Unlock()
	}
	if down {
		return control.Config{}, false
	}
	return control.Config{ConfigDigest: "ffffffffffffffff", WireDigest: "0123456789abcdef", GatewayIPs: []netip.Addr{r.lab.Pod(r.lab.G, r.outerV4())}}, true
}

func (r *rig) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fetches
}

func (r *rig) set(f func(r *rig)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(r)
}

// start runs the client on a thread that lives in the client namespace and ends
// with the client, so no other goroutine ever runs there.
// start gives the pod the routes it has before the sidecar runs, then runs it.
func (r *rig) start() {
	t, lab := r.t, r.lab
	// A pod has default routes through eth0, which the client confines.
	eth, err := lab.C.H.LinkByName("eth0")
	must(t, "client eth0", err)
	hop := lab.G
	if r.hop != nil {
		hop = r.hop
	}
	for _, gw := range []netip.Addr{lab.Pod(hop, true), lab.Pod(hop, false)} {
		zero := net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		if gw.Is6() {
			zero = net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		}
		must(t, "default route of the pod", lab.C.H.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Dst: &zero, Gw: gw.AsSlice()}))
	}
	r.run()
}

// run runs the client in the pod namespace as it is, like a restart of the sidecar.
func (r *rig) run() {
	t, lab := r.t, r.lab
	gwPod := lab.Pod(lab.G, r.outerV4())
	tcfg := r.tunnelConfig()
	tcfg.Families = r.ad.Active()
	cfg := &config.ResolvedClient{
		Flags: config.Client{ClientArgs: config.ClientArgs{TunnelDriver: r.c.Driver}, WireDigest: "0123456789abcdef"},
		ResolvedClientArgs: config.ResolvedClientArgs{
			LocalCIDRs:  []netip.Prefix{podCIDR, netip.MustParsePrefix("fd99::/64")},
			PodCIDRIPv4: podCIDR,
			PodCIDRIPv6: netip.MustParsePrefix("fd99::/64"),
			Addr:        r.ad,
			OuterFamily: r.c.Outer,
			Tunnel:      tcfg,
		},
		GatewayIPs: []netip.Addr{gwPod},
		Families:   r.clFamilies,
		Static:     r.static,
		Version:    "netns-test",
	}
	h, err := newHostAt(lab.C.Fd, func(name string) (tunnel.Driver, error) { return newDriver(name, lab.C.Fd) })
	must(t, "client host", err)
	d := newDeps(h)
	d.readyFile = r.readyFile
	d.interval = 200 * time.Millisecond
	d.timeout = time.Hour
	d.retryMin, d.retryMax = 100*time.Millisecond, 500*time.Millisecond
	// The HTTP client dials from other threads, so the dial enters the namespace.
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		var conn net.Conn
		var err error
		lab.C.Do(t, func() {
			var d net.Dialer
			conn, err = d.DialContext(ctx, network, address)
		})
		return conn, err
	}
	d.fetch = func(ctx context.Context, ip netip.Addr) (control.Config, error) {
		return control.Fetch(ctx, control.HostPort(ip), control.WithDialer(dial))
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
	return r.lab.C.Probe(r.t, r.clTun[f], internet[f], echoPort, 32)
}

// app sends datagrams to the internet address every 2 ms, without naming a
// source or device, until the returned function stops it.
func (r *rig) app(f addr.Family, payload string) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			case <-time.After(2 * time.Millisecond):
			}
			r.lab.C.Do(r.t, func() {
				conn, err := net.Dial("udp", net.JoinHostPort(internet[f].String(), strconv.Itoa(echoPort)))
				if err != nil {
					return // no route, which is what a cut off pod gets
				}
				_, _ = conn.Write([]byte(payload))
				_ = conn.Close()
			})
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}

// TestNetnsDeletedTunnelDevice deletes the tunnel devices under a running client.
// The client ends with an error, a restart builds them again, and no datagram of
// the application leaves through eth0 at any time.
func TestNetnsDeletedTunnelDevice(t *testing.T) {
	both := []addr.Family{addr.IPv4, addr.IPv6}
	for _, c := range []nstest.Case{
		{Driver: tunnel.IPIP, Outer: addr.IPv4, Families: both},
		{Driver: tunnel.VXLAN, Outer: addr.IPv4, Families: both},
	} {
		t.Run(c.String(), func(t *testing.T) {
			r := newRig(t, c)
			// The default routes of eth0 lead to the foreign pod, so a datagram that
			// follows one arrives there.
			r.hop = r.lab.X
			forward(t, r.lab.X)
			r.start()
			eventually(t, "the client to be ready", r.ready)
			polls := r.count()
			eventually(t, "polls with the tunnel in place", func() bool { return r.ready() && r.count() >= polls+3 })

			payload := strings.Repeat("a", 16)
			for _, f := range c.Families {
				defer r.app(f, payload)()
			}
			arrived := func(echo map[addr.Family]*nstest.Echo) int {
				return echo[addr.IPv4].Count(payload) + echo[addr.IPv6].Count(payload)
			}
			eventually(t, "the application to get through", func() bool { return arrived(r.gwEcho) > 0 })

			links, err := r.lab.C.H.LinkList()
			must(t, "list links", err)
			deleted := 0
			for _, l := range links {
				if a := l.Attrs(); a.Name != "lo" && a.Name != "eth0" && a.Flags&net.FlagUp != 0 {
					must(t, "delete "+a.Name, r.lab.C.H.LinkDel(l))
					deleted++
				}
			}
			if deleted == 0 {
				t.Fatal("found no tunnel device")
			}
			select {
			case err := <-r.done:
				if err == nil || !strings.Contains(err.Error(), "is lost") {
					t.Fatalf("run = %v", err)
				}
				r.done <- err
			case <-time.After(10 * time.Second):
				t.Fatal("the client kept running without its tunnel devices")
			}
			// The time until the kubelet restarts the sidecar.
			for _, f := range c.Families {
				if n := r.leaks(f); n != 0 {
					t.Errorf("%s: %d datagrams left through eth0 after the exit", f, n)
				}
			}

			must(t, "remove the ready mark", os.Remove(r.readyFile))
			r.run()
			eventually(t, "the restarted client to be ready", r.ready)
			before := arrived(r.gwEcho)
			eventually(t, "the application to get through again", func() bool { return arrived(r.gwEcho) > before })
			for _, f := range c.Families {
				if err := r.viaTunnel(f); err != nil {
					t.Errorf("%s through the tunnel after the restart: %v", f, err)
				}
			}
			if n := arrived(r.fgnEcho); n != 0 {
				t.Errorf("%d datagrams of the application left through eth0", n)
			}
		})
	}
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

			if v := r.lockAtFirstFetch; v == nil || !*v {
				t.Error("the leak lock did not exist when the first fetch arrived")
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
			f0 := r.count()
			eventually(t, "polls into the void", func() bool { return r.count() >= f0+3 })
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

			// The gateway answers again and the tunnel still works.
			r.set(func(r *rig) { r.down = false })
			f1 := r.count()
			eventually(t, "polls after the gateway came back", func() bool { return r.count() >= f1+3 })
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

// forward makes n route packets between its addresses, as a pod network router does.
func forward(t *testing.T, n *nstest.NS) {
	t.Helper()
	n.Do(t, func() {
		for _, f := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
			must(t, "enable forwarding", os.WriteFile(f, []byte("1"), 0o600))
		}
	})
}

// TestNetnsRepliesOverEth0 checks the reply routing. The foreign pod, the next hop of
// eth0, connects to the client from an address outside every route of the client,
// and the answer still goes back over eth0. A connection the client opens to the
// same address goes through the tunnel and never to the foreign pod.
func TestNetnsRepliesOverEth0(t *testing.T) {
	c := nstest.Case{Driver: tunnel.FOU, Outer: addr.IPv4, Families: []addr.Family{addr.IPv4, addr.IPv6}}
	r := newRig(t, c)
	r.hop = r.lab.X
	// The foreign pod routes the tunnel packets on to the gateway stand-in.
	forward(t, r.lab.X)
	echo := map[addr.Family]*nstest.Echo{}
	cEth, err := r.lab.C.H.LinkByName("eth0")
	must(t, "client eth0", err)
	xEth, err := r.lab.X.H.LinkByName("eth0")
	must(t, "foreign eth0", err)
	for _, f := range c.Families {
		echo[f] = r.lab.C.StartEcho(t, r.podAddr(f), 8888)
		// The foreign pod would neighbour-discover the client from its outside
		// address, and the lock drops the answer to that address.
		fam := map[addr.Family]int{addr.IPv4: netlink.FAMILY_V4, addr.IPv6: netlink.FAMILY_V6}[f]
		must(t, "neighbour of the client", r.lab.X.H.NeighSet(&netlink.Neigh{
			LinkIndex: xEth.Attrs().Index, Family: fam, State: netlink.NUD_PERMANENT,
			IP: r.podAddr(f).AsSlice(), HardwareAddr: cEth.Attrs().HardwareAddr,
		}))
	}
	r.start()
	eventually(t, "the client to be ready", r.ready)

	for _, f := range c.Families {
		src := internet[f]
		if err := r.lab.X.Probe(t, src, r.podAddr(f), 8888, 32); err != nil {
			t.Errorf("%s: the answer to a connection from %s did not come back: %v", f, src, err)
		}
		if echo[f].Count(strings.Repeat("p", 16)) == 0 {
			t.Errorf("%s: the client saw no datagram", f)
		}
		if err := r.viaTunnel(f); err != nil {
			t.Errorf("%s through the tunnel: %v", f, err)
		}
		if n := r.gwEcho[f].Count(strings.Repeat("p", 16)); n == 0 {
			t.Errorf("%s: the connection of the client did not reach the destination behind the tunnel", f)
		}
		if n := r.fgnEcho[f].Count(strings.Repeat("p", 16)); n != 0 {
			t.Errorf("%s: %d datagrams of the client reached the foreign pod over eth0", f, n)
		}
	}
}

// TestNetnsOneFamily checks that a family the pod does not route has no default
// route and stays locked.
func TestNetnsOneFamily(t *testing.T) {
	c := nstest.Case{Driver: tunnel.FOU, Outer: addr.IPv4, Families: []addr.Family{addr.IPv4, addr.IPv6}}
	r := newRig(t, c)
	r.clFamilies = []addr.Family{addr.IPv4}
	r.start()
	eventually(t, "the client to be ready", r.ready)

	if len(r.defaultRoutes(addr.IPv4)) == 0 {
		t.Error("no IPv4 default route")
	}
	if rs := r.defaultRoutes(addr.IPv6); len(rs) != 0 {
		t.Errorf("IPv6 default routes although the pod routes IPv4 only: %v", rs)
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
