// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/api"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/exit"
	"github.com/Ruakij/podexit/internal/inject"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// testConfig resolves the prod like flags of the vpn namespace, extra flags last.
func testConfig(t testing.TB, extra ...string) *config.ResolvedGateway {
	t.Helper()
	args := append([]string{
		"-gateway=gw.vpn.svc", "-routed-namespaces=vpn", "-pod-cidr-ipv4=10.42.0.0/16",
		"-tunnel-ipv4=198.18.0.0/15", "-tunnel-ipv6=fd00:172:16::/64", "-vpn-interface=wg0",
		"-local-cidrs=10.0.0.0/8,100.64.0.0/10,fd42::/55", "-dns-kubernetes=10.43.0.10",
		"-vpn-endpoints=213.152.161.151", "-vpn-ports=1637",
		"-webhook-url=https://wh.podexit.svc:443", "-webhook-ca=/nonexistent",
	}, extra...)
	var g config.Gateway
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	g.Register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	r, err := g.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	r.Version = "test"
	r.Flags.HealthListen = ""
	return r
}

func digestOf(cfg *config.ResolvedGateway) string {
	return inject.Digest(inject.Config{Version: cfg.Version, Client: cfg.Flags.ClientArgs, Addr: cfg.Addr})
}

var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type podOpt func(*corev1.Pod)

// mkPod is a routed pod of namespace vpn with the sidecar. Pods created later have
// a later creation time.
func mkPod(name, ip string, age int, opts ...podOpt) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "vpn", Name: name, UID: types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(epoch.Add(time.Duration(age) * time.Minute)),
			Annotations:       map[string]string{},
		},
		Spec: corev1.PodSpec{InitContainers: []corev1.Container{{Name: inject.ContainerName}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip, PodIPs: []corev1.PodIP{{IP: ip}},
			InitContainerStatuses: []corev1.ContainerStatus{{Name: inject.ContainerName, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}},
	}
	for _, o := range opts {
		o(p)
	}
	// The webhook stamps the hash of the annotations at admission.
	p.Annotations[annot.KeyAdmitted] = annot.Hash(p.Annotations)
	return p
}

func withAnn(k, v string) podOpt { return func(p *corev1.Pod) { p.Annotations[k] = v } }

func withController(kind, name string) podOpt {
	return func(p *corev1.Pod) {
		yes := true
		p.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: name, Controller: &yes}}
	}
}

func noSidecar(p *corev1.Pod) { p.Spec.InitContainers, p.Status.InitContainerStatuses = nil, nil }

// sidecarStopped marks the podexit client of the pod as terminated.
func sidecarStopped(p *corev1.Pod) {
	p.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: inject.ContainerName, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}}}}
}

// callLog orders the calls of all fakes.
type callLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *callLog) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *callLog) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.lines
	l.lines = nil
	return out
}

type fakeTunnel struct {
	log      *callLog
	mu       sync.Mutex
	peers    map[netip.Addr]tunnel.Peer
	setups   []tunnel.GatewayConfig
	ports    []tunnel.Port
	failAdd  map[netip.Addr]bool
	peersErr error
	// failRemove makes RemovePeer fail for these pod IPs.
	failRemove map[netip.Addr]bool
}

func (f *fakeTunnel) SetupGateway(c tunnel.GatewayConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setups = append(f.setups, c)
	f.log.add("setup mtu=%d", c.MTU)
	return nil
}

func (f *fakeTunnel) AddPeer(p tunnel.Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log.add("add %s", p.PodIP)
	if f.failAdd[p.PodIP] {
		return fmt.Errorf("add %s failed", p.PodIP)
	}
	f.peers[p.PodIP] = p
	return nil
}

func (f *fakeTunnel) RemovePeer(p tunnel.Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log.add("remove %s", p.PodIP)
	if f.failRemove[p.PodIP] {
		return fmt.Errorf("remove %s failed", p.PodIP)
	}
	delete(f.peers, p.PodIP)
	return nil
}

func (f *fakeTunnel) Peers() ([]tunnel.Peer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.peersErr != nil {
		return nil, f.peersErr
	}
	var out []tunnel.Peer
	for _, p := range f.peers {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeTunnel) SetupClient(tunnel.ClientConfig, tunnel.Peer) error { return nil }
func (f *fakeTunnel) Overhead(tunnel.Family) int                         { return 0 }
func (f *fakeTunnel) Ports() []tunnel.Port                               { return f.ports }
func (f *fakeTunnel) Check(tunnel.Config) error                          { return nil }
func (f *fakeTunnel) PeerDevices(p tunnel.Peer) (string, string) {
	d := "pe-" + p.PodIP.String()
	return d, d
}

type fakeFirewall struct {
	log   *callLog
	mu    sync.Mutex
	specs []nft.GatewaySpec
	err   error
}

func (f *fakeFirewall) Apply(s nft.GatewaySpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.specs = append(f.specs, s)
	f.log.add("nft peers=%d", len(s.Peers))
	return f.err
}

func (f *fakeFirewall) last(t testing.TB) nft.GatewaySpec {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.specs) == 0 {
		t.Fatal("no nft spec applied")
	}
	return f.specs[len(f.specs)-1]
}

type fakeRouter struct {
	log     *callLog
	mu      sync.Mutex
	flushed []netip.Addr
	cfgs    []route.GatewayConfig
	// reconcileErr and flushErr are returned by the matching call.
	reconcileErr, flushErr error
}

func (r *fakeRouter) ReconcileGateway(c route.GatewayConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cfgs = append(r.cfgs, c)
	return r.reconcileErr
}
func (r *fakeRouter) CheckRoutesVia(string, netip.Addr) error { return nil }
func (r *fakeRouter) FlushConntrack(a netip.Addr) (uint, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushed = append(r.flushed, a)
	r.log.add("flush %s", a)
	return 0, r.flushErr
}

type fakeExit struct {
	mu sync.Mutex
	st exit.State
	ch chan exit.Event
}

func (e *fakeExit) State() exit.State {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st
}
func (e *fakeExit) set(st exit.State) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.st = st
}
func (e *fakeExit) Events() <-chan exit.Event     { return e.ch }
func (e *fakeExit) Run(ctx context.Context) error { <-ctx.Done(); return nil }

func exitState(v4, v6 bool, mtu int) exit.State {
	return exit.State{
		Interface: "wg0", Exists: true, Up: true, MTU: mtu,
		IPv4: exit.FamilyState{HasAddr: v4, HasDefault: v4},
		IPv6: exit.FamilyState{HasAddr: v6, HasDefault: v6},
	}
}

type fakeLink struct{ info LinkInfo }

func (l *fakeLink) Info() (LinkInfo, error) { return l.info, nil }

type recordedEvent struct{ pod, reason, message string }

type fakeEvents struct {
	mu  sync.Mutex
	got []recordedEvent
}

func (e *fakeEvents) Event(o runtime.Object, _, reason, message string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := o.(*corev1.Pod)
	e.got = append(e.got, recordedEvent{podKey(p), reason, message})
}

func (e *fakeEvents) reasons(pod string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, ev := range e.got {
		if ev.pod == pod {
			out = append(out, ev.reason)
		}
	}
	return out
}

// rig is an agent on fakes.
type rig struct {
	a      *Agent
	cfg    *config.ResolvedGateway
	cs     *fake.Clientset
	tun    *fakeTunnel
	fw     *fakeFirewall
	rt     *fakeRouter
	ex     *fakeExit
	link   *fakeLink
	events *fakeEvents
	log    *callLog
	ctx    context.Context
}

var gatewayPodIP = netip.MustParseAddr("10.42.0.1")

func newRig(t *testing.T, cfg *config.ResolvedGateway, pods ...*corev1.Pod) *rig {
	t.Helper()
	log := &callLog{}
	r := &rig{
		cfg: cfg, log: log,
		tun:    &fakeTunnel{log: log, peers: map[netip.Addr]tunnel.Peer{}, failAdd: map[netip.Addr]bool{}, failRemove: map[netip.Addr]bool{}, ports: []tunnel.Port{{Proto: "udp", Number: 5555, Family: addr.IPv4}, {Proto: "udp", Number: 5556, Family: addr.IPv6}}},
		fw:     &fakeFirewall{log: log},
		rt:     &fakeRouter{log: log},
		ex:     &fakeExit{st: exitState(true, true, 1320), ch: make(chan exit.Event, 8)},
		link:   &fakeLink{info: LinkInfo{MTU: 1500, Addrs: []netip.Addr{gatewayPodIP}}},
		events: &fakeEvents{},
	}
	objs := make([]runtime.Object, len(pods))
	for i, p := range pods {
		objs[i] = p
	}
	r.cs = fake.NewSimpleClientset(objs...)
	a, err := newAgent(cfg, Deps{
		Clientset: r.cs, Tunnel: r.tun, Firewall: r.fw, Router: r.rt, Exit: r.ex, Pod: r.link,
		Events: r.events,
	}, Options{InstanceID: "inst"})
	if err != nil {
		t.Fatal(err)
	}
	r.a = a
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.ctx = ctx
	a.watch.start(ctx)
	if !a.watch.waitSynced(ctx) {
		t.Fatal("pod cache did not sync")
	}
	return r
}

// reconcile runs one pass and fails the test on an error.
func (r *rig) reconcile(t *testing.T) {
	t.Helper()
	if err := r.a.reconcile(); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
}

// waitFor polls cond for up to five seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// waitPods waits until the cache holds n pods.
func (r *rig) waitPods(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ps, _ := r.a.watch.list(); len(ps) == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("pod cache did not reach %d pods", n)
}

func tunnelAddr(t testing.TB, cfg *config.ResolvedGateway, ip string, f addr.Family) netip.Addr {
	t.Helper()
	a, err := cfg.Addr.Pod(netip.MustParseAddr(ip), f)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func hello(r *rig, src string) *api.HelloReply {
	return r.a.handler.HandleHello(netip.MustParseAddr(src), &api.Hello{ClientVersion: "test"})
}

func has(lines []string, prefix string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, prefix) })
}

func indexOf(lines []string, prefix string) int {
	return slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, prefix) })
}
