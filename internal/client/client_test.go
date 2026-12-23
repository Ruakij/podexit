// SPDX-License-Identifier: GPL-3.0-only

package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/miekg/dns"
)

var (
	clusterIP  = netip.MustParseAddr("10.43.0.5")
	clusterIP6 = netip.MustParseAddr("fd43::5")
	gwPod1     = netip.MustParseAddr("10.42.0.9")
	gwPod2     = netip.MustParseAddr("10.42.0.10")
	gwPod6     = netip.MustParseAddr("fd42::9")
)

const testDigest = "0123456789abcdef"

// recorder keeps the order of what the client, the host and the gateway did.
type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) add(e string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

func (r *recorder) count(e string) int {
	n := 0
	for _, x := range r.snapshot() {
		if x == e {
			n++
		}
	}
	return n
}

type setupCall struct {
	driver string
	cfg    tunnel.ClientConfig
	gw     tunnel.Peer
	// lock is the last lock spec applied when the driver was called, nil if none.
	lock *nft.ClientSpec
}

type fakeHost struct {
	rec  *recorder
	link podLink

	mu       sync.Mutex
	locks    []nft.ClientSpec
	confined [][]netip.Prefix
	setups   []setupCall
	defaults [][]route.TunnelDefault
	flushed  []netip.Addr
	setupErr error
	devices  map[addr.Family]string
	// lost is a device that LinkIndex does not find, replaced one that it finds with
	// another index. checkErr fails every LinkIndex, checks counts the failures.
	lost     string
	replaced string
	checkErr error
	checks   int
}

func newFakeHost(rec *recorder) *fakeHost {
	return &fakeHost{
		rec: rec,
		link: podLink{MTU: 1500, IPs: map[addr.Family]netip.Addr{
			addr.IPv4: netip.MustParseAddr("10.42.1.5"),
			addr.IPv6: netip.MustParseAddr("fd42::5"),
		}},
		devices: map[addr.Family]string{addr.IPv4: "podexit4", addr.IPv6: "podexit6"},
	}
}

func (h *fakeHost) ApplyLock(spec nft.ClientSpec) error {
	h.rec.add("lock")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.locks = append(h.locks, spec)
	return nil
}

func (h *fakeHost) Confine(cidrs []netip.Prefix) error {
	h.rec.add("confine")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.confined = append(h.confined, cidrs)
	return nil
}

func (h *fakeHost) lastConfined() []netip.Prefix {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.confined) == 0 {
		return nil
	}
	return h.confined[len(h.confined)-1]
}

func (h *fakeHost) PodLink() (podLink, error) { return h.link, nil }

func (h *fakeHost) SetupTunnel(driver string, cfg tunnel.ClientConfig, gw tunnel.Peer) (map[addr.Family]string, error) {
	h.rec.add("setup")
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.setupErr != nil {
		return nil, h.setupErr
	}
	call := setupCall{driver: driver, cfg: cfg, gw: gw}
	if len(h.locks) > 0 {
		call.lock = &h.locks[len(h.locks)-1]
	}
	h.setups = append(h.setups, call)
	out := map[addr.Family]string{}
	for _, f := range cfg.Families {
		out[f] = h.devices[f]
	}
	return out, nil
}

func (h *fakeHost) LinkIndex(dev string) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.checkErr != nil:
		h.checks++
		return 0, h.checkErr
	case dev == h.lost:
		return 0, errLinkGone
	case dev == h.replaced:
		return 2, nil
	}
	return 1, nil
}

func (h *fakeHost) SetDefaults(defs []route.TunnelDefault) error {
	h.rec.add("defaults")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.defaults = append(h.defaults, slices.Clone(defs))
	return nil
}

func (h *fakeHost) FlushConntrack(a netip.Addr) error {
	h.rec.add("flush")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.flushed = append(h.flushed, a)
	return nil
}

func (h *fakeHost) flushedAddrs() []netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.flushed)
}

func (h *fakeHost) Close() {}

func (h *fakeHost) lastLock() nft.ClientSpec {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.locks[len(h.locks)-1]
}

func (h *fakeHost) lockCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.locks)
}

func (h *fakeHost) lastSetup() setupCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.setups[len(h.setups)-1]
}

func (h *fakeHost) setupCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.setups)
}

func (h *fakeHost) lastDefaults() []route.TunnelDefault {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.defaults[len(h.defaults)-1]
}

func (h *fakeHost) defaultsCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.defaults)
}

// harness runs the client against a host that records and a gateway config that
// the tests change.
type harness struct {
	t      *testing.T
	rec    *recorder
	host   *fakeHost
	cfg    *config.ResolvedClient
	d      deps
	cancel context.CancelFunc
	done   chan error

	mu      sync.Mutex
	reply   control.Config
	failing map[netip.Addr]error
	asked   []netip.Addr
	// silent makes the gateway tunnel address not answer DNS.
	silent  bool
	queried []netip.Addr
}

func testConfig() *config.ResolvedClient {
	a, err := addr.New(netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fd00:172:16::/64"))
	if err != nil {
		panic(err)
	}
	return &config.ResolvedClient{
		Flags: config.Client{ClientArgs: config.ClientArgs{TunnelDriver: tunnel.FOU}, WireDigest: testDigest},
		ResolvedClientArgs: config.ResolvedClientArgs{
			LocalCIDRs:  []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("fd42::/48")},
			Addr:        a,
			PodCIDRIPv4: netip.MustParsePrefix("10.42.0.0/16"),
			PodCIDRIPv6: netip.MustParsePrefix("fd42::/56"),
			OuterFamily: addr.IPv4,
			Tunnel: tunnel.Config{
				OuterFamily: tunnel.IPv4, Families: []tunnel.Family{tunnel.IPv4, tunnel.IPv6},
				FOUPortIPv4: 5555, FOUPortIPv6: 5556, GUEPort: 5557, VXLANPort: 4789, VXLANID: 42,
			},
		},
		GatewayIPs: []netip.Addr{clusterIP, clusterIP6},
		Families:   []addr.Family{addr.IPv4, addr.IPv6},
		Static:     map[addr.Family]netip.Addr{},
		Version:    "test",
	}
}

func newHarness(t *testing.T, mod ...func(*config.ResolvedClient)) *harness {
	t.Helper()
	rec := &recorder{}
	h := &harness{
		t: t, rec: rec, host: newFakeHost(rec), cfg: testConfig(),
		reply:   control.Config{ConfigDigest: "release-1", WireDigest: testDigest, GatewayIPs: []netip.Addr{gwPod1}},
		failing: map[netip.Addr]error{},
	}
	for _, m := range mod {
		m(h.cfg)
	}
	h.d = newDeps(h.host)
	h.d.readyFile = filepath.Join(t.TempDir(), "ready")
	h.d.interval = 20 * time.Millisecond
	h.d.timeout = time.Hour
	h.d.retryMin, h.d.retryMax = 5*time.Millisecond, 20*time.Millisecond
	h.d.answers = func(_ context.Context, gw netip.Addr) error {
		rec.add("answers")
		h.mu.Lock()
		defer h.mu.Unlock()
		h.queried = append(h.queried, gw)
		if h.silent {
			return errors.New("no answer")
		}
		return nil
	}
	h.d.fetch = func(_ context.Context, ip netip.Addr) (control.Config, error) {
		rec.add("fetch")
		h.mu.Lock()
		defer h.mu.Unlock()
		h.asked = append(h.asked, ip)
		if err := h.failing[ip]; err != nil {
			return control.Config{}, err
		}
		r := h.reply
		r.GatewayIPs = slices.Clone(r.GatewayIPs)
		return r, nil
	}
	return h
}

func (h *harness) start() {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan error, 1)
	go func() { h.done <- run(ctx, h.cfg, h.d) }()
	h.t.Cleanup(func() { _ = h.stop() })
}

// stop ends the client and returns what run returned.
func (h *harness) stop() error {
	h.cancel()
	select {
	case err := <-h.done:
		h.done <- err
		return err
	case <-time.After(5 * time.Second):
		h.t.Fatal("the client did not stop")
		return nil
	}
}

func (h *harness) ready() bool { return probeFile(h.d.readyFile) == nil }

// set changes what the gateway answers.
func (h *harness) set(f func(r *control.Config, failing map[netip.Addr]error)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(&h.reply, h.failing)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func index(t *testing.T, events []string, e string) int {
	t.Helper()
	i := slices.Index(events, e)
	if i < 0 {
		t.Fatalf("event %q missing in %v", e, events)
	}
	return i
}

func TestStartOrderAndReady(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	ev := h.rec.snapshot()
	// The lock and the confinement come before the first request, the lock grows to
	// the gateway pod and its devices before the default routes move.
	if index(t, ev, "lock") >= index(t, ev, "confine") || index(t, ev, "confine") >= index(t, ev, "fetch") ||
		index(t, ev, "fetch") >= index(t, ev, "setup") || index(t, ev, "setup") >= index(t, ev, "defaults") {
		t.Errorf("order: %v", ev)
	}
	// The ports are in the lock from the start, so its input chain drops foreign
	// tunnel packets before the first poll.
	if first := h.host.locks[0]; len(first.GatewayIPs) != 0 || !slices.Equal(first.TunnelPorts, []uint16{5555, 5556}) || len(first.TunnelDevices) != 0 {
		t.Errorf("the first lock opens more than the cluster CIDRs: %+v", first)
	}
	if index(t, ev, "defaults") >= index(t, ev, "answers") {
		t.Errorf("the tunnel is not asked before its routes exist: %v", ev)
	}
	last := h.host.lastLock()
	if !slices.Equal(last.GatewayIPs, []netip.Addr{gwPod1}) || !slices.Equal(last.TunnelPorts, []uint16{5555, 5556}) ||
		!slices.Equal(last.TunnelDevices, []string{"podexit4", "podexit6"}) {
		t.Errorf("lock = %+v", last)
	}
	if want := (netip.MustParsePrefix("10.43.0.5/32")); !slices.Contains(last.ClusterCIDRs, want) {
		t.Errorf("the cluster IP of the Service is not confined as a host route: %v", last.ClusterCIDRs)
	}
	call := h.host.lastSetup()
	self := call.cfg.Self
	if self.PodIP != h.host.link.IPs[addr.IPv4] || call.gw.PodIP != gwPod1 {
		t.Errorf("setup peers: %+v %+v", self, call.gw)
	}
	cfg := h.cfg
	wantV4, err := cfg.Addr.PodTunnel(self.PodIP, addr.IPv4, netip.Addr{})
	if err != nil || self.IPv4 != wantV4 || call.gw.IPv4 != cfg.Addr.Gateway(addr.IPv4) {
		t.Errorf("tunnel addresses %v (derived %v, %v), gateway %v", self.IPv4, wantV4, err, call.gw.IPv4)
	}
}

// The ready file waits for a first answer of the gateway, and a gateway that is
// down keeps the lock and every route as it is.
func TestNotReadyWhileTheGatewayIsDown(t *testing.T) {
	h := newHarness(t)
	h.set(func(_ *control.Config, f map[netip.Addr]error) {
		f[clusterIP], f[clusterIP6] = errors.New("refused"), errors.New("refused")
	})
	h.start()
	waitFor(t, "three polls", func() bool { return h.rec.count("fetch") >= 6 })
	if h.ready() || h.host.setupCount() != 0 || h.host.defaultsCount() != 0 {
		t.Fatal("the tunnel was built without a gateway")
	}
	h.set(func(_ *control.Config, f map[netip.Addr]error) { clear(f) })
	waitFor(t, "ready", h.ready)
}

// The other family of the Service answers when one does not.
func TestPollTriesTheNextClusterIP(t *testing.T) {
	h := newHarness(t)
	h.set(func(_ *control.Config, f map[netip.Addr]error) { f[clusterIP] = errors.New("refused") })
	h.start()
	waitFor(t, "ready", h.ready)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.asked) < 2 || h.asked[0] != clusterIP || h.asked[1] != clusterIP6 {
		t.Errorf("asked %v", h.asked)
	}
}

func TestMTUFollowsTheOwnInterface(t *testing.T) {
	h := newHarness(t)
	h.host.link.MTU = 1420
	h.start()
	waitFor(t, "ready", h.ready)
	if got, want := h.host.lastSetup().cfg.MTU, 1420-tunnel.OverheadFOUIPv4; got != want {
		t.Errorf("MTU = %d, want %d", got, want)
	}
}

func TestTunnelMTUCapsTheInterfaceMTU(t *testing.T) {
	h := newHarness(t, func(c *config.ResolvedClient) { c.Flags.TunnelMTU = 1300 })
	h.start()
	waitFor(t, "ready", h.ready)
	if got := h.host.lastSetup().cfg.MTU; got != 1300 {
		t.Errorf("MTU = %d, want the cap 1300", got)
	}
}

// IPv6 needs 1280, so a smaller tunnel carries IPv4 only and IPv6 ends at the lock.
func TestSmallMTUDropsIPv6(t *testing.T) {
	h := newHarness(t, func(c *config.ResolvedClient) { c.Flags.TunnelMTU = 1000 })
	h.start()
	waitFor(t, "ready", h.ready)
	if got := h.host.lastSetup().cfg.Families; !slices.Equal(got, []tunnel.Family{tunnel.IPv4}) {
		t.Errorf("families = %v", got)
	}
	if got := h.host.lastDefaults(); len(got) != 1 || got[0].Family != addr.IPv4 {
		t.Errorf("defaults = %+v", got)
	}
}

// A pod that routes IPv4 only builds no IPv6 device and no IPv6 default route.
func TestFamiliesOfThePod(t *testing.T) {
	h := newHarness(t, func(c *config.ResolvedClient) { c.Families = []addr.Family{addr.IPv4} })
	h.start()
	waitFor(t, "ready", h.ready)
	if got := h.host.lastDefaults(); len(got) != 1 || got[0].Family != addr.IPv4 {
		t.Errorf("defaults = %+v", got)
	}
	if got := h.host.lastLock().TunnelDevices; !slices.Equal(got, []string{"podexit4"}) {
		t.Errorf("devices = %v", got)
	}
}

func TestStaticAddress(t *testing.T) {
	static := netip.MustParseAddr("198.19.0.77")
	h := newHarness(t, func(c *config.ResolvedClient) { c.Static[addr.IPv4] = static })
	h.start()
	waitFor(t, "ready", h.ready)
	if got := h.host.lastSetup().cfg.Self.IPv4; got != static {
		t.Errorf("IPv4 tunnel address = %v, want the static %v", got, static)
	}
}

func TestVXLANRoutesViaTheGatewayOnLink(t *testing.T) {
	h := newHarness(t, func(c *config.ResolvedClient) { c.Flags.TunnelDriver = tunnel.VXLAN })
	h.host.devices = map[addr.Family]string{addr.IPv4: "podexit", addr.IPv6: "podexit"}
	h.start()
	waitFor(t, "ready", h.ready)
	want := []route.TunnelDefault{
		{Dev: "podexit", Family: addr.IPv4, Gw: h.cfg.Addr.Gateway(addr.IPv4)},
		{Dev: "podexit", Family: addr.IPv6, Gw: h.cfg.Addr.Gateway(addr.IPv6)},
	}
	if got := h.host.lastDefaults(); !slices.Equal(got, want) {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}
	if got := h.host.lastLock(); !slices.Equal(got.TunnelDevices, []string{"podexit"}) || !slices.Equal(got.TunnelPorts, []uint16{4789}) {
		t.Errorf("lock = %+v", got)
	}
}

func TestIPIPOpensTheProtocols(t *testing.T) {
	h := newHarness(t, func(c *config.ResolvedClient) { c.Flags.TunnelDriver = tunnel.IPIP })
	h.start()
	waitFor(t, "ready", h.ready)
	got := h.host.lastLock()
	if !slices.Equal(got.TunnelProtocols, []uint8{4, 41}) || len(got.TunnelPorts) != 0 {
		t.Errorf("lock = %+v", got)
	}
}

// The lock carries the tunnel ports before the driver binds them.
func TestLockOpensThePortsBeforeTheDriverBinds(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	h.host.mu.Lock()
	defer h.host.mu.Unlock()
	if first := h.host.setups[0]; first.lock == nil || !slices.Equal(first.lock.TunnelPorts, []uint16{5555, 5556}) ||
		!slices.Equal(first.lock.GatewayIPs, []netip.Addr{gwPod1}) {
		t.Errorf("lock at the first setup: %+v", first.lock)
	}
}

// A gateway without an address of the outer family cannot be reached, so the client
// keeps asking until it has one.
func TestGatewayNeedsTheOuterFamily(t *testing.T) {
	h := newHarness(t)
	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.GatewayIPs = []netip.Addr{gwPod6} })
	h.start()
	waitFor(t, "two polls", func() bool { return h.rec.count("fetch") >= 2 })
	if h.ready() || h.host.setupCount() != 0 {
		t.Fatal("the tunnel was built towards a gateway of the other family")
	}
	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.GatewayIPs = []netip.Addr{gwPod6, gwPod1} })
	waitFor(t, "ready", h.ready)
}

// A new set of gateway pod IPs retargets the tunnel and the lock, the same set
// does not.
func TestGatewayIPChangeRetargets(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	time.Sleep(100 * time.Millisecond)
	if n := h.host.setupCount(); n != 1 {
		t.Fatalf("%d setups for an unchanged gateway", n)
	}
	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.GatewayIPs = []netip.Addr{gwPod2} })
	waitFor(t, "a second setup", func() bool { return h.host.setupCount() == 2 })
	if got := h.host.lastSetup().gw.PodIP; got != gwPod2 {
		t.Errorf("remote = %v, want %v", got, gwPod2)
	}
	if got := h.host.lastLock().GatewayIPs; !slices.Equal(got, []netip.Addr{gwPod2}) {
		t.Errorf("lock gateways = %v, want only the new pod", got)
	}
	if !h.ready() {
		t.Error("the client is not ready after a retarget")
	}
}

// The order of the addresses in the answer does not retarget.
func TestAddressOrderDoesNotRetarget(t *testing.T) {
	h := newHarness(t)
	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.GatewayIPs = []netip.Addr{gwPod1, gwPod6} })
	h.start()
	waitFor(t, "ready", h.ready)
	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.GatewayIPs = []netip.Addr{gwPod6, gwPod1} })
	n := h.rec.count("fetch")
	waitFor(t, "more polls", func() bool { return h.rec.count("fetch") >= n+3 })
	if got := h.host.setupCount(); got != 1 {
		t.Errorf("%d setups, want 1", got)
	}
}

// A failed poll keeps the tunnel, the lock and the ready file.
func TestFailedPollKeepsState(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	locks, defs := h.host.lockCount(), h.host.defaultsCount()
	h.set(func(_ *control.Config, f map[netip.Addr]error) {
		f[clusterIP], f[clusterIP6] = errors.New("refused"), errors.New("refused")
	})
	n := h.rec.count("fetch")
	waitFor(t, "failed polls", func() bool { return h.rec.count("fetch") >= n+6 })
	if h.host.setupCount() != 1 || h.host.lockCount() != locks || h.host.defaultsCount() != defs || !h.ready() {
		t.Errorf("state changed: %d setups, %d locks, %d defaults, ready %v", h.host.setupCount(), h.host.lockCount(), h.host.defaultsCount(), h.ready())
	}
}

func TestSetupFailureIsFatalAndKeepsTheLock(t *testing.T) {
	h := newHarness(t)
	h.host.setupErr = errors.New("no fou module")
	h.start()
	select {
	case err := <-h.done:
		h.done <- err
		if err == nil || !strings.Contains(err.Error(), "no fou module") {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the client kept retrying a failure that cannot heal")
	}
	if h.ready() || h.host.lockCount() == 0 {
		t.Errorf("ready %v, locks %d", h.ready(), h.host.lockCount())
	}
}

func TestLostTunnelDeviceIsFatal(t *testing.T) {
	for want, lose := range map[string]func(*fakeHost){
		"tunnel device podexit6 is lost":     func(h *fakeHost) { h.lost = "podexit6" },
		"tunnel device podexit6 is replaced": func(h *fakeHost) { h.replaced = "podexit6" },
	} {
		t.Run(want, func(t *testing.T) {
			h := newHarness(t)
			h.start()
			waitFor(t, "ready", h.ready)
			h.host.mu.Lock()
			lose(h.host)
			h.host.mu.Unlock()
			select {
			case err := <-h.done:
				h.done <- err
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("run returned %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the client kept running without its tunnel device")
			}
		})
	}
}

func TestFailedDeviceCheckKeepsRunning(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	h.host.mu.Lock()
	h.host.checkErr = errors.New("no buffer space available")
	h.host.mu.Unlock()
	waitFor(t, "repeated checks", func() bool {
		h.host.mu.Lock()
		defer h.host.mu.Unlock()
		return h.host.checks >= 3
	})
	if err := h.stop(); err != nil {
		t.Errorf("run returned %v", err)
	}
}

func TestShutdownReturnsNil(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	if err := h.stop(); err != nil {
		t.Errorf("run returned %v on shutdown", err)
	}
}

func TestShutdownWhileWaitingForTheGateway(t *testing.T) {
	h := newHarness(t)
	h.set(func(_ *control.Config, f map[netip.Addr]error) {
		f[clusterIP], f[clusterIP6] = errors.New("refused"), errors.New("refused")
	})
	h.start()
	waitFor(t, "a poll", func() bool { return h.rec.count("fetch") >= 2 })
	if err := h.stop(); err != nil {
		t.Errorf("run returned %v on shutdown", err)
	}
}

func (h *harness) lastQueried() []netip.Addr {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.queried)
}

func (h *harness) setSilent(v bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.silent = v
}

// A gateway that does not answer through the tunnel is not ready, whatever the
// config poll says: the answer is the proof that the gateway has the peer.
func TestNotReadyUntilTheTunnelAnswers(t *testing.T) {
	h := newHarness(t)
	h.setSilent(true)
	h.start()
	waitFor(t, "three queries", func() bool { return h.rec.count("answers") >= 3 })
	if h.ready() {
		t.Fatal("ready without a DNS answer through the tunnel")
	}
	if h.host.setupCount() != 1 {
		t.Errorf("%d setups while waiting, want the one tunnel", h.host.setupCount())
	}
	for _, gw := range h.lastQueried() {
		if gw != h.cfg.Addr.Gateway(addr.IPv4) && gw != h.cfg.Addr.Gateway(addr.IPv6) {
			t.Fatalf("queried %v, not a gateway tunnel address", gw)
		}
	}
	h.setSilent(false)
	waitFor(t, "ready", h.ready)
}

// After a retarget the new gateway has to answer before the client marks itself
// ready again, which a closed tunnel removed.
func TestAnswerIsNeededAfterTheTunnelClosed(t *testing.T) {
	h := newHarness(t)
	h.d.timeout = 60 * time.Millisecond
	h.start()
	waitFor(t, "ready", h.ready)
	h.set(func(_ *control.Config, f map[netip.Addr]error) {
		f[clusterIP], f[clusterIP6] = errors.New("refused"), errors.New("refused")
	})
	waitFor(t, "not ready", func() bool { return !h.ready() })
	h.setSilent(true)
	h.set(func(_ *control.Config, f map[netip.Addr]error) { clear(f) })
	waitFor(t, "the tunnel rebuilt", func() bool { return h.host.setupCount() == 2 })
	n := h.rec.count("answers")
	waitFor(t, "queries", func() bool { return h.rec.count("answers") >= n+3 })
	if h.ready() {
		t.Fatal("ready again without an answer")
	}
	h.setSilent(false)
	waitFor(t, "ready", h.ready)
}

// An answer of a gateway with another wireDigest changes nothing, another
// configDigest (a release or an image) does not matter.
func TestWireDigestMismatchIsRefused(t *testing.T) {
	h := newHarness(t)
	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.WireDigest = "ffffffffffffffff" })
	h.start()
	waitFor(t, "three polls", func() bool { return h.rec.count("fetch") >= 6 })
	if h.ready() || h.host.setupCount() != 0 {
		t.Fatal("the tunnel was built towards a gateway of another configuration")
	}
	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.WireDigest = testDigest })
	waitFor(t, "ready", h.ready)

	h.set(func(r *control.Config, _ map[netip.Addr]error) {
		r.WireDigest, r.GatewayIPs = "ffffffffffffffff", []netip.Addr{gwPod2}
	})
	n := h.rec.count("fetch")
	waitFor(t, "polls", func() bool { return h.rec.count("fetch") >= n+4 })
	if got := h.host.lastLock().GatewayIPs; h.host.setupCount() != 1 || !slices.Equal(got, []netip.Addr{gwPod1}) {
		t.Errorf("state changed by a refused answer: %d setups, lock gateways %v", h.host.setupCount(), got)
	}
}

// A gateway of another release or image, with the same wire format, keeps serving
// the sidecar.
func TestOtherConfigDigestIsAccepted(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	h.set(func(r *control.Config, _ map[netip.Addr]error) {
		r.ConfigDigest, r.GatewayIPs = "release-2", []netip.Addr{gwPod2}
	})
	waitFor(t, "the retarget", func() bool {
		return slices.Equal(h.host.lastLock().GatewayIPs, []netip.Addr{gwPod2})
	})
	if !h.ready() {
		t.Error("not ready after the retarget to a gateway of another release")
	}
}

// The gateway IP of the other family is never used, so it does not have to lie
// inside the local CIDRs, and the lock never names it.
func TestOtherFamilyOutsideTheCIDRsIsIgnored(t *testing.T) {
	h := newHarness(t)
	h.set(func(r *control.Config, _ map[netip.Addr]error) {
		r.GatewayIPs = []netip.Addr{gwPod1, netip.MustParseAddr("2001:db8::1")}
	})
	h.start()
	waitFor(t, "ready", h.ready)
	h.host.mu.Lock()
	defer h.host.mu.Unlock()
	for _, l := range h.host.locks {
		if slices.Contains(l.GatewayIPs, netip.MustParseAddr("2001:db8::1")) {
			t.Fatalf("the lock opened for the other family: %v", l.GatewayIPs)
		}
	}
	if got := h.host.locks[len(h.host.locks)-1].GatewayIPs; !slices.Equal(got, []netip.Addr{gwPod1}) {
		t.Errorf("lock gateways %v", got)
	}
}

// Gateway IPs of the outer family outside the pod CIDR or of a special kind, and more
// than one per family, never reach the lock.
func TestUnboundedGatewayIPsAreRefused(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	linkLocal := netip.MustParseAddr("169.254.1.1")
	for name, ips := range map[string][]netip.Addr{
		"loopback":                {loopback},
		"link-local":              {linkLocal},
		"outside the pod CIDR":    {netip.MustParseAddr("192.168.1.1")},
		"a service IP":            {clusterIP},
		"unspecified":             {netip.IPv4Unspecified()},
		"multicast":               {netip.MustParseAddr("224.0.0.1")},
		"broadcast":               {netip.MustParseAddr("255.255.255.255")},
		"outer one loopback":      {loopback, gwPod6},
		"one inside, one outside": {gwPod1, linkLocal},
		"two of one family":       {gwPod1, gwPod2},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.set(func(r *control.Config, _ map[netip.Addr]error) { r.GatewayIPs = ips })
			h.start()
			waitFor(t, "three polls", func() bool { return h.rec.count("fetch") >= 6 })
			if h.ready() || h.host.setupCount() != 0 {
				t.Fatal("the tunnel was built towards an unbounded answer")
			}
			for _, l := range h.host.locks {
				if len(l.GatewayIPs) != 0 {
					t.Fatalf("the lock opened for %v", l.GatewayIPs)
				}
			}
		})
	}
}

// When no poll succeeded for the timeout the gateway set is empty and the default routes are
// gone, and the first answer opens the tunnel again.
func TestTunnelClosesAfterFailedPolls(t *testing.T) {
	h := newHarness(t)
	h.d.timeout = 60 * time.Millisecond
	h.start()
	waitFor(t, "ready", h.ready)
	h.set(func(_ *control.Config, f map[netip.Addr]error) {
		f[clusterIP], f[clusterIP6] = errors.New("refused"), errors.New("refused")
	})
	waitFor(t, "not ready", func() bool { return !h.ready() })
	// The ports stay, so the input chain drops foreign tunnel packets while closed.
	if got := h.host.lastLock(); len(got.GatewayIPs) != 0 || !slices.Equal(got.TunnelPorts, []uint16{5555, 5556}) {
		t.Errorf("the closed lock: %+v", got)
	}
	if got := h.host.lastDefaults(); len(got) != 0 {
		t.Errorf("default routes %v stay while closed", got)
	}
	// The flush follows the removal of the ready mark.
	waitFor(t, "flushed", func() bool { return len(h.host.flushedAddrs()) > 0 })
	if got := h.host.flushedAddrs(); !slices.Equal(got, []netip.Addr{gwPod1}) {
		t.Errorf("flushed %v, want the gateway pod", got)
	}
	h.set(func(_ *control.Config, f map[netip.Addr]error) { clear(f) })
	waitFor(t, "ready", h.ready)
	if got := h.host.lastLock().GatewayIPs; !slices.Equal(got, []netip.Addr{gwPod1}) {
		t.Errorf("lock gateways %v after the recovery", got)
	}
	if got := h.host.lastDefaults(); len(got) == 0 {
		t.Error("no default routes after the recovery")
	}
}

// A tunnel that came back but is not proven yet is closed again by failed polls.
func TestClosesAgainAfterAReopenWithoutAnswer(t *testing.T) {
	h := newHarness(t)
	h.d.timeout = 60 * time.Millisecond
	h.start()
	waitFor(t, "ready", h.ready)
	failAll := func(_ *control.Config, f map[netip.Addr]error) {
		f[clusterIP], f[clusterIP6] = errors.New("refused"), errors.New("refused")
	}
	h.set(failAll)
	waitFor(t, "closed", func() bool { return len(h.host.lastLock().GatewayIPs) == 0 })

	// The gateway is back, the tunnel is rebuilt, but the DNS stays silent.
	h.setSilent(true)
	h.set(func(_ *control.Config, f map[netip.Addr]error) { clear(f) })
	waitFor(t, "reopened", func() bool { return len(h.host.lastLock().GatewayIPs) != 0 })
	if h.ready() {
		t.Fatal("ready without an answer")
	}
	flushes := len(h.host.flushedAddrs())
	h.set(failAll)
	waitFor(t, "closed again", func() bool {
		return len(h.host.lastLock().GatewayIPs) == 0 && len(h.host.lastDefaults()) == 0 && len(h.host.flushedAddrs()) > flushes
	})
}

// Failed polls within the timeout keep the tunnel.
func TestFailedPollsWithinTheTimeoutKeepTheTunnel(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	h.set(func(_ *control.Config, f map[netip.Addr]error) {
		f[clusterIP], f[clusterIP6] = errors.New("refused"), errors.New("refused")
	})
	n := h.rec.count("fetch")
	waitFor(t, "polls", func() bool { return h.rec.count("fetch") >= n+6 })
	if !h.ready() || len(h.host.flushedAddrs()) != 0 {
		t.Error("the tunnel closed early")
	}
}

// A retarget drops the conntrack entries of the old gateway pod.
func TestRetargetFlushesTheOldGateway(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.GatewayIPs = []netip.Addr{gwPod2} })
	waitFor(t, "a flush", func() bool { return len(h.host.flushedAddrs()) > 0 })
	if got := h.host.flushedAddrs(); !slices.Equal(got, []netip.Addr{gwPod1}) {
		t.Errorf("flushed %v, want only the old gateway pod", got)
	}
}

// serveDNS answers every query on a loopback UDP port with h and returns the
// address and a channel of the queried names.
func serveDNS(t *testing.T, h func(m *dns.Msg) *dns.Msg) (string, <-chan string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	names := make(chan string, 4)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		names <- r.Question[0].Name + dns.TypeToString[r.Question[0].Qtype]
		_ = w.WriteMsg(h(r))
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), names
}

// The proof asks for the PTR of the gateway tunnel address, which the gateway
// answers itself, and accepts only a NOERROR answer.
func TestDNSProofAsksTheLocalPTR(t *testing.T) {
	gw := netip.MustParseAddr("198.19.0.1")
	for name, tc := range map[string]struct {
		rcode int
		ok    bool
	}{
		"answered":    {dns.RcodeSuccess, true},
		"servfail":    {dns.RcodeServerFailure, false},
		"nonexistent": {dns.RcodeNameError, false},
	} {
		t.Run(name, func(t *testing.T) {
			server, names := serveDNS(t, func(r *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				m.SetRcode(r, tc.rcode)
				return m
			})
			err := dnsPTR(t.Context(), server, gw)
			if (err == nil) != tc.ok {
				t.Errorf("dnsPTR = %v, want ok %v", err, tc.ok)
			}
			if got := <-names; got != "1.0.19.198.in-addr.arpa.PTR" {
				t.Errorf("queried %q", got)
			}
		})
	}
}

// The routes carry the gateway pod IPs, so the tunnel packets find a way out. The lock
// opens them for the tunnel ports only. Without local CIDRs nothing else is routed.
func TestHostRoutesForTheGatewayPod(t *testing.T) {
	h := newHarness(t, func(c *config.ResolvedClient) { c.LocalCIDRs = nil })
	h.start()
	waitFor(t, "ready", h.ready)

	h.host.mu.Lock()
	first := h.host.confined[0]
	h.host.mu.Unlock()
	svc4, svc6 := netip.PrefixFrom(clusterIP, 32), netip.PrefixFrom(clusterIP6, 128)
	if want := []netip.Prefix{svc4, svc6}; !slices.Equal(first, want) {
		t.Errorf("the routes before the first poll: %v, want %v", first, want)
	}
	want := append(slices.Clone(first), netip.PrefixFrom(gwPod1, 32))
	if got := h.host.lastConfined(); !slices.Equal(got, want) {
		t.Errorf("the routes with the gateway pod: %v, want %v", got, want)
	}
	for _, l := range h.host.locks {
		if slices.Contains(l.ClusterCIDRs, netip.PrefixFrom(gwPod1, 32)) {
			t.Errorf("the lock opens the gateway pod for new connections: %v", l.ClusterCIDRs)
		}
	}

	h.set(func(r *control.Config, _ map[netip.Addr]error) { r.GatewayIPs = []netip.Addr{gwPod2} })
	waitFor(t, "the route of the new gateway pod", func() bool {
		return slices.Contains(h.host.lastConfined(), netip.PrefixFrom(gwPod2, 32))
	})
	if slices.Contains(h.host.lastConfined(), netip.PrefixFrom(gwPod1, 32)) {
		t.Errorf("the route of the old gateway pod stays: %v", h.host.lastConfined())
	}
}

// A gateway pod inside a local CIDR is routed once, and an unchanged gateway does
// not route again.
func TestRoutesAreNotRepeated(t *testing.T) {
	h := newHarness(t, func(c *config.ResolvedClient) {
		c.LocalCIDRs = []netip.Prefix{netip.PrefixFrom(gwPod1, 32)}
	})
	h.start()
	waitFor(t, "ready", h.ready)
	time.Sleep(100 * time.Millisecond)
	h.host.mu.Lock()
	defer h.host.mu.Unlock()
	if len(h.host.confined) != 1 {
		t.Errorf("%d route sets: %v", len(h.host.confined), h.host.confined)
	}
}
