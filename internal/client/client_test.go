// SPDX-License-Identifier: GPL-3.0-only

package client

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/api"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
)

var (
	loopback = netip.MustParseAddr("127.0.0.1")
	dnsAddr  = netip.MustParseAddr("10.43.0.10")
)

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
	setupErr error
	devices  map[addr.Family]string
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
	if len(spec.GatewayIPs) > 1 {
		h.rec.add("lock-two-gateways")
	}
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

func (h *fakeHost) SetDefaults(defs []route.TunnelDefault) error {
	h.rec.add("defaults")
	h.mu.Lock()
	defer h.mu.Unlock()
	h.defaults = append(h.defaults, slices.Clone(defs))
	return nil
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

// fakeGateway is a gateway control server on loopback with a reply that tests change.
type fakeGateway struct {
	rec  *recorder
	port uint16

	mu       sync.Mutex
	status   api.Status
	reply    api.HelloReply
	families []addr.Family
	down     bool
	// echoNonce, if set, replaces the nonce of the echo replies, like a pod that
	// answers in the place of the gateway.
	echoNonce string
}

func baseReply() api.HelloReply {
	return api.HelloReply{
		Status:  api.StatusOK,
		Pod:     api.Addrs{IPv4: netip.MustParseAddr("198.18.1.5"), IPv6: netip.MustParseAddr("fd00:172:16::5")},
		Gateway: api.Addrs{IPv4: netip.MustParseAddr("198.19.0.1"), IPv6: netip.MustParseAddr("fd00:172:16::1")},
		Driver:  tunnel.FOU,
		Ports: []api.Port{
			{Family: addr.IPv4, Proto: "udp", Number: 5555},
			{Family: addr.IPv6, Proto: "udp", Number: 5556},
		},
		Outer:          addr.IPv4,
		Families:       []addr.Family{addr.IPv4, addr.IPv6},
		MTU:            1400,
		GatewayVersion: "gw-test",
		InstanceID:     "inst-1",
		ParamsDigest:   "digest-1",
		Nonce:          goodNonce,
	}
}

const (
	goodNonce  = "00112233445566778899aabbccddeeff"
	otherNonce = "ffeeddccbbaa99887766554433221100"
)

func newFakeGateway(t *testing.T, rec *recorder) *fakeGateway {
	t.Helper()
	g := &fakeGateway{rec: rec, status: api.StatusOK, reply: baseReply(), families: []addr.Family{addr.IPv4, addr.IPv6}}
	srv, err := control.NewServer(control.ServerConfig{InstanceID: "srv", Rate: 10000, Burst: 10000}, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.SetListen([]netip.AddrPort{netip.AddrPortFrom(loopback, 0)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	g.port = srv.Addrs()[0].Port()
	return g
}

func (g *fakeGateway) HandleHello(_ netip.Addr, _ *api.Hello) *api.HelloReply {
	g.rec.add("hello")
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.down {
		return nil
	}
	r := g.reply
	r.Status = g.status
	if g.status != api.StatusOK {
		r = api.HelloReply{Status: g.status, Message: "test", InstanceID: g.reply.InstanceID}
	}
	return &r
}

func (g *fakeGateway) HandleEcho(_ netip.Addr, _ *api.Echo) *api.EchoReply {
	g.rec.add("echo")
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.down {
		return nil
	}
	nonce := g.reply.Nonce
	if g.echoNonce != "" {
		nonce = g.echoNonce
	}
	return &api.EchoReply{InstanceID: g.reply.InstanceID, ParamsDigest: g.reply.ParamsDigest, Nonce: nonce, Families: g.families}
}

func (g *fakeGateway) update(f func(g *fakeGateway)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f(g)
}

// harness runs the client against a fake host and a fake gateway.
type harness struct {
	t       *testing.T
	rec     *recorder
	host    *fakeHost
	gw      *fakeGateway
	d       deps
	cancel  context.CancelFunc
	done    chan error
	mu      sync.Mutex
	gateway []netip.Addr
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	rec := &recorder{}
	h := &harness{t: t, rec: rec, host: newFakeHost(rec), gw: newFakeGateway(t, rec), gateway: []netip.Addr{loopback}}
	h.d = newDeps(h.host)
	h.d.readyFile = filepath.Join(t.TempDir(), "ready")
	h.d.controlPort = h.gw.port
	h.d.interval = 20 * time.Millisecond
	h.d.retryMin, h.d.retryMax = 5*time.Millisecond, 20*time.Millisecond
	h.d.helloOpts = []control.Option{control.WithTimeout(100 * time.Millisecond), control.WithRetries(0)}
	h.d.resolve = func(context.Context, string, []netip.Addr) ([]netip.Addr, error) {
		rec.add("resolve")
		h.mu.Lock()
		defer h.mu.Unlock()
		return slices.Clone(h.gateway), nil
	}
	h.d.echo = func(ctx context.Context, _, _ netip.Addr, seq uint64, nonce, instanceID string) (*api.EchoReply, error) {
		r, err := control.Echo(ctx, netip.AddrPortFrom(loopback, h.gw.port), seq, control.WithNonce(nonce, instanceID),
			control.WithTimeout(100*time.Millisecond), control.WithRetries(0))
		if err != nil && ctx.Err() == nil {
			rec.add("echo-lost")
		}
		return r, err
	}
	return h
}

func testConfig() *config.ResolvedClient {
	return &config.ResolvedClient{
		Flags: config.Client{ClientArgs: config.ClientArgs{
			GatewayName:     "gw.vpn.svc.cluster.local",
			KeepaliveMisses: 2,
		}},
		ResolvedClientArgs: config.ResolvedClientArgs{
			DNSKubernetes: []netip.Addr{dnsAddr},
			LocalCIDRs:    []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")},
		},
		Version: "test",
	}
}

func (h *harness) start() {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan error, 1)
	go func() { h.done <- run(ctx, testConfig(), h.d) }()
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

func (h *harness) setGateways(as ...netip.Addr) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gateway = as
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
	// A mark of an earlier run must not make the probe pass.
	if err := markReady(h.d.readyFile); err != nil {
		t.Fatal(err)
	}
	h.gw.update(func(g *fakeGateway) { g.status = api.StatusUnknown })
	h.start()
	waitFor(t, "a hello", func() bool { return h.rec.count("hello") > 0 })
	if h.ready() {
		t.Fatal("ready before the tunnel is up, a stale mark was kept")
	}
	h.gw.update(func(g *fakeGateway) { g.status = api.StatusOK })
	waitFor(t, "ready", h.ready)

	ev := h.rec.snapshot()
	if ev[0] != "lock" || ev[1] != "confine" {
		t.Fatalf("the lock and the routes come first, got %v", ev[:2])
	}
	lock, confine, resolve := index(t, ev, "lock"), index(t, ev, "confine"), index(t, ev, "resolve")
	hello, setup, defaults, echo := index(t, ev, "hello"), index(t, ev, "setup"), index(t, ev, "defaults"), index(t, ev, "echo")
	if lock >= confine || confine >= resolve || resolve >= hello || hello >= setup || setup >= defaults || defaults >= echo {
		t.Fatalf("order wrong: %v", ev)
	}

	h.host.mu.Lock()
	first := h.host.locks[0]
	h.host.mu.Unlock()
	if len(first.GatewayIPs) != 0 || len(first.TunnelDevices) != 0 || len(first.TunnelPorts) != 0 {
		t.Errorf("the first lock opens only the cluster, got %+v", first)
	}
	if !slices.Contains(first.ClusterCIDRs, netip.MustParsePrefix("10.43.0.10/32")) {
		t.Errorf("kube-dns is missing from the first lock: %v", first.ClusterCIDRs)
	}
	last := h.host.lastLock()
	if !slices.Equal(last.GatewayIPs, []netip.Addr{loopback}) || last.ControlPort != h.gw.port ||
		!slices.Equal(last.TunnelPorts, []uint16{5555, 5556}) || !slices.Equal(last.TunnelDevices, []string{"podexit4", "podexit6"}) {
		t.Errorf("final lock = %+v", last)
	}
	want := []route.TunnelDefault{{Dev: "podexit4", Family: addr.IPv4}, {Dev: "podexit6", Family: addr.IPv6}}
	if got := h.host.lastDefaults(); !slices.Equal(got, want) {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}
	call := h.host.lastSetup()
	if call.driver != tunnel.FOU || call.cfg.MTU != 1400 || call.cfg.Self.PodIP != h.host.link.IPs[addr.IPv4] ||
		call.gw.PodIP != loopback || call.cfg.FOUPortIPv4 != 5555 || call.cfg.FOUPortIPv6 != 5556 ||
		call.cfg.Self.IPv4 != baseReply().Pod.IPv4 || call.gw.IPv6 != baseReply().Gateway.IPv6 {
		t.Errorf("setup = %+v", call)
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

func TestUnknownIsRetried(t *testing.T) {
	h := newHarness(t)
	h.gw.update(func(g *fakeGateway) { g.status = api.StatusUnknown })
	h.start()
	waitFor(t, "three hellos", func() bool { return h.rec.count("hello") >= 3 })
	if h.ready() || h.host.setupCount() != 0 {
		t.Fatal("the tunnel was built for an unknown pod")
	}
	h.gw.update(func(g *fakeGateway) { g.status = api.StatusOK })
	waitFor(t, "ready", h.ready)
}

func TestCollisionAndStaleStayLocked(t *testing.T) {
	for _, st := range []api.Status{api.StatusCollision, api.StatusStale} {
		t.Run(string(st), func(t *testing.T) {
			h := newHarness(t)
			h.gw.update(func(g *fakeGateway) { g.status = st })
			h.start()
			waitFor(t, "three hellos", func() bool { return h.rec.count("hello") >= 3 })
			if h.ready() || h.host.setupCount() != 0 || h.host.defaultsCount() != 0 {
				t.Fatal("a pod without a tunnel got a tunnel or the ready mark")
			}
			if len(h.host.lastLock().TunnelDevices) != 0 {
				t.Fatal("the lock opened a tunnel device")
			}
			// The gateway lets go of the address, the pod gets it.
			h.gw.update(func(g *fakeGateway) { g.status = api.StatusOK })
			waitFor(t, "ready", h.ready)
		})
	}
}

func TestWithdrawnFamilyGetsNoDefaultRoute(t *testing.T) {
	h := newHarness(t)
	h.gw.update(func(g *fakeGateway) {
		g.reply.Families = []addr.Family{addr.IPv4}
		g.reply.Pod.IPv6, g.reply.Gateway.IPv6 = netip.Addr{}, netip.Addr{}
		g.reply.Ports = g.reply.Ports[:1]
		g.families = []addr.Family{addr.IPv4}
	})
	h.start()
	waitFor(t, "ready", h.ready)
	if got, want := h.host.lastDefaults(), []route.TunnelDefault{{Dev: "podexit4", Family: addr.IPv4}}; !slices.Equal(got, want) {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}
	if c := h.host.lastSetup(); c.cfg.Self.IPv6.IsValid() || !slices.Equal(c.cfg.Families, []addr.Family{addr.IPv4}) {
		t.Errorf("setup = %+v", c)
	}
}

func TestVXLANRoutesViaTheGatewayOnLink(t *testing.T) {
	h := newHarness(t)
	h.host.devices = map[addr.Family]string{addr.IPv4: "podexit", addr.IPv6: "podexit"}
	h.gw.update(func(g *fakeGateway) {
		g.reply.Driver = tunnel.VXLAN
		g.reply.Ports = []api.Port{{Proto: "udp", Number: 4789}}
	})
	h.start()
	waitFor(t, "ready", h.ready)
	r := baseReply()
	want := []route.TunnelDefault{
		{Dev: "podexit", Family: addr.IPv4, Gw: r.Gateway.IPv4},
		{Dev: "podexit", Family: addr.IPv6, Gw: r.Gateway.IPv6},
	}
	if got := h.host.lastDefaults(); !slices.Equal(got, want) {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}
	if got := h.host.lastLock(); !slices.Equal(got.TunnelDevices, []string{"podexit"}) || !slices.Equal(got.TunnelPorts, []uint16{4789}) {
		t.Errorf("lock = %+v", got)
	}
}

func TestIPIPOpensTheProtocols(t *testing.T) {
	h := newHarness(t)
	h.gw.update(func(g *fakeGateway) {
		g.reply.Driver = tunnel.IPIP
		g.reply.Ports = nil
	})
	h.start()
	waitFor(t, "ready", h.ready)
	got := h.host.lastLock()
	if !slices.Equal(got.TunnelProtocols, []uint8{4, 41}) || len(got.TunnelPorts) != 0 {
		t.Errorf("lock = %+v", got)
	}
}

// The lock carries the tunnel ports of the reply before the driver binds them, on
// the first build and on a reconfigure alike.
func TestLockOpensThePortsBeforeTheDriverBinds(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	n := h.host.setupCount()
	h.gw.update(func(g *fakeGateway) {
		g.reply.InstanceID, g.reply.ParamsDigest = "inst-2", "digest-2"
		g.reply.Ports = []api.Port{{Family: addr.IPv4, Proto: "udp", Number: 6001}, {Family: addr.IPv6, Proto: "udp", Number: 6002}}
	})
	waitFor(t, "a second setup", func() bool { return h.host.setupCount() > n })

	h.host.mu.Lock()
	defer h.host.mu.Unlock()
	if first := h.host.setups[0]; first.lock == nil || !slices.Equal(first.lock.TunnelPorts, []uint16{5555, 5556}) {
		t.Errorf("lock at the first setup: %+v", first.lock)
	}
	if again := h.host.setups[n]; again.lock == nil || !slices.Equal(again.lock.TunnelPorts, []uint16{6001, 6002}) {
		t.Errorf("lock at the setup after the change: %+v", again.lock)
	}
}

func TestChangedReplyReconfigures(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	n := h.host.setupCount()

	// A new agent instance with another MTU, without IPv6.
	h.gw.update(func(g *fakeGateway) {
		g.reply.InstanceID, g.reply.ParamsDigest = "inst-2", "digest-2"
		g.reply.MTU = 1300
		g.reply.Families = []addr.Family{addr.IPv4}
		g.reply.Pod.IPv6, g.reply.Gateway.IPv6 = netip.Addr{}, netip.Addr{}
		g.reply.Ports = g.reply.Ports[:1]
		g.families = []addr.Family{addr.IPv4}
	})
	waitFor(t, "a second setup", func() bool { return h.host.setupCount() > n })
	waitFor(t, "echo of the new instance", func() bool {
		return slices.Equal(h.host.lastDefaults(), []route.TunnelDefault{{Dev: "podexit4", Family: addr.IPv4}})
	})
	c := h.host.lastSetup()
	if c.cfg.MTU != 1300 || !slices.Equal(c.cfg.Families, []addr.Family{addr.IPv4}) {
		t.Errorf("setup after the change = %+v", c)
	}
	if got := h.host.lastLock(); !slices.Equal(got.TunnelDevices, []string{"podexit4"}) || !slices.Equal(got.TunnelPorts, []uint16{5555}) {
		t.Errorf("lock after the change = %+v", got)
	}
	// The keepalive settles on the new instance, so no further rebuild follows.
	m := h.host.setupCount()
	e := h.rec.count("echo")
	waitFor(t, "more echos", func() bool { return h.rec.count("echo") > e+3 })
	if h.host.setupCount() != m {
		t.Error("the client keeps rebuilding the tunnel")
	}
}

// echoesBeforeHello waits for the first hello after the events from index
// start and returns the echoes the client counted as lost until then.
func lostEchoesBeforeHello(t *testing.T, rec *recorder, start int) int {
	t.Helper()
	var echoes int
	waitFor(t, "a new hello", func() bool {
		echoes = 0
		for _, e := range rec.snapshot()[start:] {
			switch e {
			case "hello":
				return true
			case "echo-lost":
				echoes++
			}
		}
		return false
	})
	return echoes
}

// An echo reply of the same instance with another nonce is no answer: the pod
// that sends it took over the gateway address and never saw the hello reply. It
// counts as a lost echo, so the client says hello again only after the
// keepalive misses.
func TestEchoWithAnotherNonceCountsAsLost(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	start := len(h.rec.snapshot())
	h.gw.update(func(g *fakeGateway) { g.echoNonce = otherNonce })
	if n := lostEchoesBeforeHello(t, h.rec, start); n != 2 {
		t.Errorf("%d lost echoes before the new hello, want the 2 misses", n)
	}
}

// A restarted gateway has a new key, so its echo reply carries another nonce and
// another instance ID. The instance change makes the client say hello at once,
// without waiting for the misses.
func TestRestartedGatewayTriggersHelloAtOnce(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	start := len(h.rec.snapshot())
	h.gw.update(func(g *fakeGateway) {
		g.reply.InstanceID = "inst-2"
		g.reply.Nonce = otherNonce
	})
	if n := lostEchoesBeforeHello(t, h.rec, start); n != 0 {
		t.Errorf("%d lost echoes before the new hello, want none", n)
	}
}

func TestFamilyWithdrawalInEchoTriggersHello(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	hellos := h.rec.count("hello")
	h.gw.update(func(g *fakeGateway) { g.families = []addr.Family{addr.IPv4} })
	waitFor(t, "a new hello", func() bool { return h.rec.count("hello") > hellos })
}

func TestGatewayDownKeepsLockAndRoutes(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	locks, defaults, setups := h.host.lockCount(), h.host.defaultsCount(), h.host.setupCount()

	h.gw.update(func(g *fakeGateway) { g.down = true })
	hellos := h.rec.count("hello")
	waitFor(t, "hellos into the void", func() bool { return h.rec.count("hello") >= hellos+3 })
	if !h.ready() {
		t.Error("the ready mark of a running pod went away")
	}
	if h.host.lockCount() != locks || h.host.defaultsCount() != defaults || h.host.setupCount() != setups {
		t.Error("lock, routes or tunnel changed while the gateway was down")
	}

	h.gw.update(func(g *fakeGateway) { g.down = false })
	waitFor(t, "the tunnel rebuilt", func() bool { return h.host.setupCount() > setups })
	e := h.rec.count("echo")
	waitFor(t, "keepalive again", func() bool { return h.rec.count("echo") > e+3 })
}

func TestGatewayAddressChangeFollowsInTheLock(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	other := netip.MustParseAddr("127.0.0.2")
	h.setGateways(loopback, other)
	h.gw.update(func(g *fakeGateway) { g.reply.InstanceID = "inst-2" })
	waitFor(t, "the new address in the lock", func() bool {
		return slices.Contains(h.host.lastLock().GatewayIPs, other)
	})
	// The lock with both addresses precedes the hello that follows the lookup.
	var ev []string
	waitFor(t, "the hello after the lock", func() bool {
		ev = h.rec.snapshot()
		i := slices.Index(ev, "lock-two-gateways")
		return i >= 0 && i+1 < len(ev)
	})
	i := index(t, ev, "lock-two-gateways")
	if ev[i-1] != "lock" || ev[i+1] != "hello" {
		t.Errorf("events around the lock: %v", ev[i-2:i+2])
	}
	waitFor(t, "the tunnel rebuilt", func() bool { return h.host.setupCount() >= 2 })
}

func TestSetupFailureIsFatalAndKeepsTheLock(t *testing.T) {
	h := newHarness(t)
	h.host.setupErr = errors.New("module fou missing")
	h.start()
	select {
	case err := <-h.done:
		h.done <- err
		if err == nil {
			t.Fatal("run returned nil")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not fail")
	}
	if h.ready() {
		t.Error("ready after a failed setup")
	}
	if h.host.lockCount() == 0 {
		t.Error("no lock")
	}
}

func TestShutdownReturnsNil(t *testing.T) {
	h := newHarness(t)
	h.start()
	waitFor(t, "ready", h.ready)
	if err := h.stop(); err != nil {
		t.Fatalf("run = %v", err)
	}
}

func TestShutdownWhileWaitingForTheGateway(t *testing.T) {
	h := newHarness(t)
	h.gw.update(func(g *fakeGateway) { g.down = true })
	h.start()
	waitFor(t, "a hello", func() bool { return h.rec.count("hello") > 0 })
	if err := h.stop(); err != nil {
		t.Fatalf("run = %v", err)
	}
	if h.ready() {
		t.Error("ready")
	}
}

func TestTunnelConfig(t *testing.T) {
	r := baseReply()
	cfg, err := tunnelConfig(&r)
	if err != nil || cfg.FOUPortIPv4 != 5555 || cfg.FOUPortIPv6 != 5556 || cfg.OuterFamily != addr.IPv4 {
		t.Fatalf("fou: %+v %v", cfg, err)
	}
	r.Ports = r.Ports[:1]
	if _, err := tunnelConfig(&r); err == nil {
		t.Error("fou without the IPv6 port for an IPv6 family")
	}
	v := baseReply()
	v.Driver, v.Ports = tunnel.VXLAN, []api.Port{{Proto: "udp", Number: 4790}}
	if cfg, err := tunnelConfig(&v); err != nil || cfg.VXLANPort != 4790 || cfg.VXLANID != tunnel.DefaultVXLANID {
		t.Errorf("vxlan default VNI: %+v %v", cfg, err)
	}
	v.VXLANID = 77
	if cfg, err := tunnelConfig(&v); err != nil || cfg.VXLANID != 77 {
		t.Errorf("vxlan VNI from the reply: %+v %v", cfg, err)
	}
	g := baseReply()
	g.Driver, g.Ports = tunnel.GUE, []api.Port{{Proto: "udp", Number: 5557}}
	if cfg, err := tunnelConfig(&g); err != nil || cfg.GUEPort != 5557 {
		t.Errorf("gue: %+v %v", cfg, err)
	}
	g.Ports = nil
	if _, err := tunnelConfig(&g); err == nil {
		t.Error("gue without a port")
	}
	i := baseReply()
	i.Driver, i.Ports = tunnel.IPIP, nil
	if _, err := tunnelConfig(&i); err != nil {
		t.Errorf("ipip: %v", err)
	}
}
