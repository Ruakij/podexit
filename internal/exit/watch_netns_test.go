// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package exit

import (
	"context"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/addr"
)

// env is a throwaway network namespace, a watcher on it and what the watcher
// logged.
type env struct {
	t  *testing.T
	ns netns.NsHandle
	h  *netlink.Handle
	w  *Watcher

	mu    sync.Mutex
	lines []string
}

func newEnv(t *testing.T, iface string, families []addr.Family) *env {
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
	w, err := NewAt(ns, Config{Interface: iface, Families: families})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ns: ns, h: h, w: w}
	w.Settle = 40 * time.Millisecond
	w.Resync = time.Hour
	w.warn = func(s string) { e.log("warn: " + s) }
	w.info = func(s string) { e.log("info: " + s) }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = w.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		w.Close()
	})
	return e
}

func (e *env) log(s string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lines = append(e.lines, s)
}

func (e *env) logged() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.lines...)
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// waitFor reads events until the new state satisfies pred.
func (e *env) waitFor(what string, pred func(State) bool) State {
	e.t.Helper()
	if st := e.w.State(); pred(st) {
		return st
	}
	timeout := time.After(20 * time.Second)
	for {
		select {
		case ev := <-e.w.Events():
			if pred(ev.New) {
				return ev.New
			}
		case <-timeout:
			e.t.Fatalf("timeout waiting for %s, state %+v", what, e.w.State())
		}
	}
}

// expectNoEvent fails if an event arrives within d.
func (e *env) expectNoEvent(d time.Duration) {
	e.t.Helper()
	select {
	case ev := <-e.w.Events():
		e.t.Fatalf("unexpected event %+v", ev)
	case <-time.After(d):
	}
}

func (e *env) hasLine(want string) bool {
	for _, l := range e.logged() {
		if l == want {
			return true
		}
	}
	return false
}

func ipnet(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func (e *env) addAddr(link netlink.Link, cidr string) {
	e.t.Helper()
	ip, n, err := net.ParseCIDR(cidr)
	e.must(err)
	n.IP = ip
	e.must(e.h.AddrAdd(link, &netlink.Addr{IPNet: n, Flags: unix.IFA_F_NODAD}))
}

func (e *env) addDummy(name string) netlink.Link {
	e.t.Helper()
	e.must(e.h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: 1420}}))
	l, err := e.h.LinkByName(name)
	e.must(err)
	e.must(e.h.LinkSetUp(l))
	return l
}

// defaultRoute adds a default route into table, as a VPN client does.
func (e *env) defaultRoute(link netlink.Link, v6 bool, table int) *netlink.Route {
	e.t.Helper()
	dst := ipnet("0.0.0.0/0")
	if v6 {
		dst = ipnet("::/0")
	}
	r := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst, Table: table, Scope: netlink.SCOPE_LINK}
	e.must(e.h.RouteAdd(r))
	return r
}

// setSysctl writes a sysctl in the namespace from a locked thread that entered it.
func (e *env) setSysctl(path, value string) {
	e.t.Helper()
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := netns.Get()
		if err != nil {
			errc <- err
			return
		}
		defer orig.Close()
		if err := netns.Set(e.ns); err != nil {
			errc <- err
			return
		}
		werr := os.WriteFile(path, []byte(value), 0o644)
		if err := netns.Set(orig); err != nil {
			errc <- err
			return
		}
		runtime.UnlockOSThread()
		errc <- werr
	}()
	e.must(<-errc)
}

func TestVPNInterfaceLifecycle(t *testing.T) {
	e := newEnv(t, "wg0", nil)

	// gluetun brings wg0 up after the agent.
	st := e.w.State()
	if st.Exists || st.Usable(addr.IPv4) || st.Usable(addr.IPv6) {
		t.Fatalf("initial state with no interface = %+v", st)
	}

	wg := e.addDummy("wg0")
	e.addAddr(wg, "10.2.0.2/32")
	e.addAddr(wg, "fd99::2/128")
	e.defaultRoute(wg, false, 51820)
	st = e.waitFor("IPv4 usable", func(s State) bool { return s.Usable(addr.IPv4) })
	if st.Usable(addr.IPv6) || st.MTU != 1420 || !st.Up {
		t.Errorf("state = %+v", st)
	}

	// IPv6 gets its default route later, which is a transition on its own.
	r6 := e.defaultRoute(wg, true, 51820)
	e.waitFor("IPv6 usable", func(s State) bool { return s.Usable(addr.IPv6) })
	e.must(e.h.RouteDel(r6))
	e.waitFor("IPv6 unusable", func(s State) bool { return !s.Usable(addr.IPv6) })
	if !e.w.State().Usable(addr.IPv4) {
		t.Error("IPv4 lost with the IPv6 default route")
	}

	// A new MTU is a state change without a usability change.
	e.must(e.h.LinkSetMTU(wg, 1380))
	e.waitFor("MTU", func(s State) bool { return s.MTU == 1380 })

	// The interface goes away and comes back with another index.
	e.must(e.h.LinkDel(wg))
	st = e.waitFor("interface gone", func(s State) bool { return !s.Exists })
	if st.Usable(addr.IPv4) || st.Reason(addr.IPv4) != "exit wg0 does not exist" {
		t.Errorf("state = %+v", st)
	}
	wg = e.addDummy("wg0")
	e.addAddr(wg, "10.2.0.2/32")
	e.defaultRoute(wg, false, 51820)
	e.waitFor("IPv4 back", func(s State) bool { return s.Usable(addr.IPv4) })

	// The administrative state counts.
	e.must(e.h.LinkSetDown(wg))
	st = e.waitFor("down", func(s State) bool { return !s.Up })
	if st.Reason(addr.IPv4) != "exit wg0 is down" {
		t.Errorf("reason = %q", st.Reason(addr.IPv4))
	}

	for _, want := range []string{
		"warn: IPv4 unavailable: exit wg0 does not exist",
		"warn: IPv6 unavailable: exit wg0 does not exist",
		"info: IPv4 available: exit wg0 has an IPv4 address and default route",
		"warn: IPv6 unavailable: exit wg0 has no IPv6 default route, running IPv4 only",
		"info: IPv6 available: exit wg0 has an IPv6 address and default route",
		"warn: IPv4 unavailable: exit wg0 is down",
	} {
		if !e.hasLine(want) {
			t.Errorf("missing log line %q in %q", want, e.logged())
		}
	}
	for _, l := range e.logged() {
		if strings.Contains(l, "running IPv6 only") {
			t.Errorf("unexpected line %q", l)
		}
	}
}

// OpenVPN with redirect-gateway def1 leaves the default route and adds a route for
// each half of the address space.
func TestDefaultRouteInTwoHalves(t *testing.T) {
	e := newEnv(t, "tun0", []addr.Family{addr.IPv4})
	tun := e.addDummy("tun0")
	e.addAddr(tun, "10.8.0.2/24")
	half := func(cidr string) {
		e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: tun.Attrs().Index, Dst: ipnet(cidr), Scope: netlink.SCOPE_LINK}))
	}
	half("0.0.0.0/1")
	e.waitFor("address", func(s State) bool { return s.IPv4.HasAddr })
	if e.w.State().Usable(addr.IPv4) {
		t.Error("usable with one half")
	}
	half("128.0.0.0/1")
	e.waitFor("IPv4 usable", func(s State) bool { return s.Usable(addr.IPv4) })
}

// A retried subscription must not leave the goroutines behind that drain the
// channels of the subscriptions that did not start.
func TestFailedSubscriptionLeaksNoGoroutine(t *testing.T) {
	w, err := New(Config{Interface: "tun0", Families: []addr.Family{addr.IPv4}})
	if err != nil {
		t.Fatal(err)
	}
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Setrlimit(unix.RLIMIT_NOFILE, &old) }()
	// The lowest file limit at which the link subscription still gets its socket
	// and the address subscription does not.
	found := false
	for lim := uint64(3); lim < 60 && !found; lim++ {
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: lim, Max: old.Max}); err != nil {
			t.Fatal(err)
		}
		s, err := w.subscribe()
		if err == nil {
			s.stop()
			break
		}
		found = strings.Contains(err.Error(), "subscribe to addresses")
	}
	if !found {
		t.Skip("no file limit makes only the address subscription fail")
	}
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()
	for range 50 {
		if s, err := w.subscribe(); err == nil {
			s.stop()
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	if d := runtime.NumGoroutine() - before; d > 5 {
		t.Errorf("%d goroutines left behind by 50 failed subscriptions", d)
	}
}

func TestDisableIPv6(t *testing.T) {
	e := newEnv(t, "wg0", nil)
	wg := e.addDummy("wg0")
	e.addAddr(wg, "10.2.0.2/32")
	e.addAddr(wg, "fd99::2/128")
	e.defaultRoute(wg, false, 51820)
	e.defaultRoute(wg, true, 51820)
	e.waitFor("both usable", func(s State) bool { return s.Usable(addr.IPv4) && s.Usable(addr.IPv6) })

	e.setSysctl("/proc/sys/net/ipv6/conf/wg0/disable_ipv6", "1")
	st := e.waitFor("IPv6 disabled", func(s State) bool { return s.DisableIPv6 })
	if st.Usable(addr.IPv6) || !st.Usable(addr.IPv4) {
		t.Errorf("state = %+v", st)
	}
	if !e.hasLine("warn: IPv6 unavailable: disable_ipv6 is set in the network namespace, running IPv4 only") {
		t.Errorf("log = %q", e.logged())
	}

	// Enabling it again does not bring the address and route back by itself.
	e.setSysctl("/proc/sys/net/ipv6/conf/wg0/disable_ipv6", "0")
	e.addAddr(wg, "fd99::2/128")
	e.defaultRoute(wg, true, 51820)
	e.waitFor("IPv6 back", func(s State) bool { return s.Usable(addr.IPv6) })

	// The sysctl for all interfaces counts as well, and no event fires for it when
	// nothing else changes, so the periodic resync finds it.
	e.setSysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1")
	e.waitFor("all disabled", func(s State) bool { return s.DisableIPv6 })
}

func TestResyncFindsSilentSysctl(t *testing.T) {
	e := newEnv(t, "wg0", nil)
	e.w.Resync = 100 * time.Millisecond
	wg := e.addDummy("wg0")
	e.addAddr(wg, "10.2.0.2/32")
	e.defaultRoute(wg, false, 51820)
	e.waitFor("IPv4 usable", func(s State) bool { return s.Usable(addr.IPv4) })
	// disable_ipv6 on the default for new interfaces changes nothing of wg0 and
	// sends no event.
	e.setSysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1")
	e.waitFor("disable_ipv6", func(s State) bool { return s.DisableIPv6 })
}

func TestIPv6OffOnPurposeIsSilent(t *testing.T) {
	e := newEnv(t, "wg0", []addr.Family{addr.IPv4})
	wg := e.addDummy("wg0")
	e.addAddr(wg, "10.2.0.2/32")
	e.defaultRoute(wg, false, 51820)
	e.waitFor("IPv4 usable", func(s State) bool { return s.Usable(addr.IPv4) })
	for _, l := range e.logged() {
		if strings.Contains(l, "IPv6") {
			t.Errorf("logged %q for a family that is off", l)
		}
	}
}

func TestDirectModeInterface(t *testing.T) {
	e := newEnv(t, DirectInterface, nil)
	e.must(e.h.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}, PeerName: "peer0"}))
	peer, err := e.h.LinkByName("peer0")
	e.must(err)
	e.must(e.h.LinkSetUp(peer))
	eth0, err := e.h.LinkByName("eth0")
	e.must(err)
	e.must(e.h.LinkSetUp(eth0))
	e.addAddr(eth0, "10.42.0.5/32")
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Dst: ipnet("10.42.0.1/32"), Scope: netlink.SCOPE_LINK}))
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Dst: ipnet("0.0.0.0/0"), Gw: net.ParseIP("10.42.0.1")}))
	st := e.waitFor("IPv4 via eth0", func(s State) bool { return s.Usable(addr.IPv4) })
	if st.Usable(addr.IPv6) {
		t.Errorf("IPv6 usable without an address or route: %+v", st)
	}
	// The default route of the main table counts, and so does an ECMP-free
	// IPv6 one once it exists.
	e.addAddr(eth0, "fd42::5/128")
	e.must(e.h.RouteAdd(&netlink.Route{LinkIndex: eth0.Attrs().Index, Dst: ipnet("::/0"), Gw: net.ParseIP("fe80::1")}))
	e.waitFor("IPv6 via eth0", func(s State) bool { return s.Usable(addr.IPv6) })
}

func TestForeignInterfaceChangesAreIgnored(t *testing.T) {
	e := newEnv(t, "wg0", nil)
	other := e.addDummy("other0")
	e.addAddr(other, "192.0.2.1/24")
	e.defaultRoute(other, false, 254)
	e.expectNoEvent(300 * time.Millisecond)
}
