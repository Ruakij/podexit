// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/exit"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/tunnel"
)

func TestReconcileBuildsPeers(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0),
		mkPod("b", "10.42.2.6", 1),
		mkPod("plain", "10.42.3.7", 2, noSidecar),
	)
	r.reconcile(t)

	if len(r.tun.setups) != 1 {
		t.Fatalf("SetupGateway ran %d times", len(r.tun.setups))
	}
	gc := r.tun.setups[0]
	// fou over IPv4: 1500 - 28, capped by the exit MTU 1320.
	if gc.MTU != 1320 || gc.Self.PodIP != gatewayPodIP || gc.Self.IPv4 != cfg.Addr.Gateway(addr.IPv4) || gc.Self.IPv6 != cfg.Addr.Gateway(addr.IPv6) {
		t.Errorf("gateway config: %+v", gc)
	}
	if len(r.tun.peers) != 2 {
		t.Fatalf("peers in the tunnel: %v", r.tun.peers)
	}
	want := tunnel.Peer{PodIP: netip.MustParseAddr("10.42.1.5"), IPv4: tunnelAddr(t, cfg, "10.42.1.5", addr.IPv4), IPv6: tunnelAddr(t, cfg, "10.42.1.5", addr.IPv6)}
	if got := r.tun.peers[want.PodIP]; got != want {
		t.Errorf("peer a = %+v, want %+v", got, want)
	}

	spec := r.fw.last(t)
	if len(spec.Peers) != 2 || spec.Peers[0].Device4 != "pe-10.42.1.5" || spec.Peers[0].Device6 != "pe-10.42.1.5" {
		t.Errorf("nft peers: %+v", spec.Peers)
	}
	if spec.Exit != config.ExitVPN || spec.ExitInterface != "wg0" || spec.DNSPort != DNSPort || spec.ControlPort != control.Port || !spec.IPv6Available || !spec.MSSClamp || spec.ConnectionLimit != config.DefaultConnectionLimit {
		t.Errorf("spec: %+v", spec)
	}
	if !reflect.DeepEqual(spec.GatewayAddrs, []netip.Addr{cfg.Addr.Gateway(addr.IPv4), cfg.Addr.Gateway(addr.IPv6)}) {
		t.Errorf("gateway addresses %v", spec.GatewayAddrs)
	}

	// The directory answers from the table.
	v4, v6, ok := r.a.dir.Lookup("vpn", "a")
	if !ok || v4 != want.IPv4 || v6 != want.IPv6 {
		t.Errorf("directory a = %v %v %v", v4, v6, ok)
	}
	if ns, pod, ok := r.a.dir.Reverse(want.IPv4); !ok || ns != "vpn" || pod != "a" {
		t.Errorf("reverse = %q %q %v", ns, pod, ok)
	}
	if _, _, ok := r.a.dir.Lookup("vpn", "plain"); ok {
		t.Error("a pod without the sidecar has a DNS name")
	}
}

func TestReconcileIsIdempotent(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0),
		mkPod("b", "10.42.2.6", 1),
	)
	r.reconcile(t)
	first := r.log.take()
	spec1 := r.fw.last(t)
	r.reconcile(t)
	second := r.log.take()

	if !has(first, "setup") || !has(first, "add 10.42.1.5") || !has(first, "add 10.42.2.6") {
		t.Errorf("first pass: %v", first)
	}
	for _, l := range second {
		if len(l) >= 3 && (l[:3] == "set" || l[:3] == "add" || l[:3] == "rem" || l[:3] == "flu") {
			t.Errorf("the second pass changed the tunnel: %v", second)
		}
	}
	if !reflect.DeepEqual(spec1, r.fw.last(t)) {
		t.Errorf("the nft spec changed without a change of the pods")
	}
}

// A restarted agent finds the peers of its predecessor in the kernel and only adds
// the missing ones, then removes the ones whose pod is gone.
func TestRestartAdoptsKernelState(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0),
		mkPod("b", "10.42.2.6", 1),
	)
	a := tunnel.Peer{PodIP: netip.MustParseAddr("10.42.1.5"), IPv4: tunnelAddr(t, cfg, "10.42.1.5", addr.IPv4), IPv6: tunnelAddr(t, cfg, "10.42.1.5", addr.IPv6)}
	old := tunnel.Peer{PodIP: netip.MustParseAddr("10.42.9.9"), IPv4: tunnelAddr(t, cfg, "10.42.9.9", addr.IPv4), IPv6: tunnelAddr(t, cfg, "10.42.9.9", addr.IPv6)}
	r.tun.peers[a.PodIP] = a
	r.tun.peers[old.PodIP] = old
	r.reconcile(t)
	lines := r.log.take()
	if !has(lines, "add 10.42.2.6") || !has(lines, "remove 10.42.9.9") {
		t.Errorf("pass: %v", lines)
	}
	if _, ok := r.tun.peers[old.PodIP]; ok || len(r.tun.peers) != 2 {
		t.Errorf("peers after the pass: %v", r.tun.peers)
	}
}

// Deleting a pod removes its peer after the firewall and the hello answers stopped
// naming it, and flushes the conntrack entries of its tunnel addresses.
func TestPodDeleteRemovesPeerAndFlushesConntrack(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0),
		mkPod("b", "10.42.2.6", 1),
	)
	r.reconcile(t)
	r.log.take()
	if !r.hasPeer("10.42.2.6") {
		t.Fatal("b has no peer")
	}

	if err := r.cs.CoreV1().Pods("vpn").Delete(r.ctx, "b", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	r.waitPods(t, 1)
	r.reconcile(t)
	lines := r.log.take()

	nft, rm, fl := indexOf(lines, "nft peers=1"), indexOf(lines, "remove 10.42.2.6"), indexOf(lines, "flush ")
	if nft < 0 || rm < nft || fl < rm {
		t.Fatalf("want nft, then remove, then flush: %v", lines)
	}
	wantFlush := []netip.Addr{tunnelAddr(t, cfg, "10.42.2.6", addr.IPv4), tunnelAddr(t, cfg, "10.42.2.6", addr.IPv6)}
	if !reflect.DeepEqual(r.rt.flushed, wantFlush) {
		t.Errorf("flushed %v, want %v", r.rt.flushed, wantFlush)
	}
	if _, ok := r.tun.peers[netip.MustParseAddr("10.42.2.6")]; ok {
		t.Error("the peer is still in the tunnel")
	}
	if _, _, ok := r.a.dir.Lookup("vpn", "b"); ok {
		t.Error("the deleted pod keeps its DNS name")
	}
}

// A terminating pod keeps its tunnel while its object exists with a non-terminal
// phase, so a sidecar that runs through the grace period keeps its traffic. The
// peer goes when the pod reaches a terminal phase or is deleted.
func TestTerminatingPodKeepsPeerUntilTerminalOrDeleted(t *testing.T) {
	cfg := testConfig(t)
	now := metav1.Now()
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, func(p *corev1.Pod) { p.DeletionTimestamp = &now }),
	)
	r.reconcile(t)
	if len(r.tun.peers) != 1 || len(r.fw.last(t).Peers) != 1 {
		t.Fatalf("peers %v spec %v", r.tun.peers, r.fw.last(t).Peers)
	}

	pod, err := r.cs.CoreV1().Pods("vpn").Get(r.ctx, "a", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pod.Status.Phase = corev1.PodSucceeded
	if _, err := r.cs.CoreV1().Pods("vpn").UpdateStatus(r.ctx, pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the terminal phase in the cache", func() bool {
		ps, _ := r.a.watch.list()
		return len(ps) == 1 && ps[0].Status.Phase == corev1.PodSucceeded
	})
	r.reconcile(t)
	if len(r.tun.peers) != 0 || len(r.fw.last(t).Peers) != 0 {
		t.Errorf("after the terminal phase: peers %v spec %v", r.tun.peers, r.fw.last(t).Peers)
	}
}

// The tunnel is set up again, and every peer added again, when the MTU changes.
func TestMTUChangeRebuildsPeers(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	r.reconcile(t)
	r.log.take()
	r.ex.set(exitState(true, true, 1280))
	r.reconcile(t)
	lines := r.log.take()
	if !has(lines, "setup mtu=1280") || !has(lines, "add 10.42.1.5") {
		t.Errorf("pass: %v", lines)
	}
}

// The exit MTU is remembered while the VPN interface is away.
func TestExitMTUSurvivesAFlap(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	r.reconcile(t)
	down := exit.State{Interface: "wg0"}
	r.ex.set(down)
	r.reconcile(t)
	if got := r.a.exitMTU; got != 1320 {
		t.Errorf("mtu %d after the interface vanished", got)
	}
}

// Ready follows the last pass and the exit: a failed pass or a vpn exit that
// serves no family is not ready, and it recovers with the next good pass.
func TestReadinessFollowsReconcileAndExit(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	if r.a.ready.Load() {
		t.Fatal("ready before the first pass")
	}
	r.reconcile(t)
	if !r.a.ready.Load() {
		t.Fatal("not ready after a good pass")
	}

	r.tun.peersErr = context.DeadlineExceeded
	if err := r.a.reconcile(); err == nil {
		t.Fatal("no error")
	}
	if r.a.ready.Load() {
		t.Error("ready after a failed pass")
	}
	r.tun.peersErr = nil
	r.reconcile(t)
	if !r.a.ready.Load() {
		t.Error("not ready after the repair")
	}

	r.ex.set(exit.State{Interface: "wg0"})
	r.reconcile(t)
	if r.a.ready.Load() {
		t.Error("ready while the exit interface is missing")
	}
	r.ex.set(exitState(false, true, 1400))
	r.reconcile(t)
	if !r.a.ready.Load() {
		t.Error("not ready while one family is usable")
	}
	r.ex.set(exitState(false, false, 1400))
	r.reconcile(t)
	if r.a.ready.Load() {
		t.Error("ready while the exit has no usable family")
	}
	r.ex.set(exitState(true, true, 1400))
	r.reconcile(t)
	if !r.a.ready.Load() {
		t.Error("not ready after the exit returned")
	}
}

// Direct mode has no VPN interface, so the exit state does not gate readiness.
func TestDirectModeIsReadyWithoutExitFamilies(t *testing.T) {
	cfg := testConfig(t, "-exit=direct", "-vpn-interface=", "-dns-upstream=1.1.1.1")
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	r.ex.set(exit.State{})
	r.reconcile(t)
	if !r.a.ready.Load() {
		t.Error("not ready in direct mode")
	}
}

func TestFailedAddKeepsThePodOutOfTheFirewall(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0),
		mkPod("b", "10.42.2.6", 1),
	)
	r.tun.failAdd[netip.MustParseAddr("10.42.2.6")] = true
	if err := r.a.reconcile(); err == nil {
		t.Fatal("a failed AddPeer is not reported")
	}
	if !r.a.ready.Load() {
		t.Error("one pod without a tunnel takes the gateway out of the Service")
	}
	if got := len(r.fw.last(t).Peers); got != 1 {
		t.Errorf("nft peers %d, want only the pod with a tunnel", got)
	}
	if r.hasPeer("10.42.2.6") {
		t.Error("a pod without a tunnel has a peer")
	}
	// The next pass repairs it.
	delete(r.tun.failAdd, netip.MustParseAddr("10.42.2.6"))
	r.reconcile(t)
	if !r.hasPeer("10.42.2.6") {
		t.Error("the repair did not add the peer")
	}
}

func TestDeletedTunnelDeviceIsSetUpAgain(t *testing.T) {
	r := newRig(t, testConfig(t), mkPod("a", "10.42.1.5", 0))
	r.reconcile(t)
	r.tun.gone = true
	clear(r.tun.peers)
	if err := r.a.reconcile(); err == nil {
		t.Fatal("a peer without a device is not reported")
	}
	r.reconcile(t)
	if !r.hasPeer("10.42.1.5") || len(r.tun.setups) != 2 {
		t.Errorf("peer %v after %d setups, want it after a second setup", r.hasPeer("10.42.1.5"), len(r.tun.setups))
	}
}

// Only a failure of the gateway as a whole takes it out of the Service. The error
// of a single pod is retried, and the pods that work keep their tunnels.
func TestReadinessCountsOnlyGlobalFailures(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0),
		mkPod("b", "10.42.2.6", 1),
	)
	r.reconcile(t)
	if !r.a.ready.Load() {
		t.Fatal("not ready after a good pass")
	}

	// The tunnel of a pod that goes away cannot be removed, and neither can its
	// conntrack entries be flushed.
	if err := r.cs.CoreV1().Pods("vpn").Delete(r.ctx, "b", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the deletion in the cache", func() bool {
		ps, _ := r.a.watch.list()
		return len(ps) == 1
	})
	r.tun.failRemove[netip.MustParseAddr("10.42.2.6")] = true
	if err := r.a.reconcile(); err == nil || !strings.Contains(err.Error(), "remove the tunnel of 10.42.2.6") {
		t.Fatalf("a failed RemovePeer: %v", err)
	}
	if !r.a.ready.Load() {
		t.Error("a tunnel that cannot be removed takes the gateway out of the Service")
	}
	delete(r.tun.failRemove, netip.MustParseAddr("10.42.2.6"))
	r.rt.flushErr = errors.New("flush refused")
	if err := r.a.reconcile(); err == nil || !strings.Contains(err.Error(), "flush the conntrack entries") {
		t.Fatalf("a failed flush: %v", err)
	}
	if !r.a.ready.Load() {
		t.Error("a failed conntrack flush takes the gateway out of the Service")
	}
	r.rt.flushErr = nil

	// A failure of the gateway as a whole does.
	r.fw.err = errors.New("nft refused")
	if err := r.a.reconcile(); err == nil {
		t.Fatal("a failed nft apply is not reported")
	}
	if r.a.ready.Load() {
		t.Error("ready after a failed nft apply")
	}
	r.fw.err = nil
	r.reconcile(t)
	if !r.a.ready.Load() {
		t.Fatal("not ready after the repair")
	}
	r.rt.reconcileErr = errors.New("netlink refused")
	if err := r.a.reconcile(); err == nil {
		t.Fatal("a failed route reconcile is not reported")
	}
	if r.a.ready.Load() {
		t.Error("ready after a failed route reconcile")
	}
}

// Without the kernel state no peer is touched and the firewall stays.
func TestTunnelListFailureChangesNothing(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	r.reconcile(t)
	n := len(r.fw.specs)
	r.log.take()
	r.tun.peersErr = context.DeadlineExceeded
	if err := r.a.reconcile(); err == nil {
		t.Fatal("no error")
	}
	if len(r.fw.specs) != n || len(r.log.take()) != 0 {
		t.Error("the pass changed the system")
	}
}

func TestForwardsNeedAGrant(t *testing.T) {
	cfg := testConfig(t, "-forward-allow=vpn/qb=tcp/6517+udp/6517")
	granted := mkPod("granted", "10.42.1.5", 0, withAnn(annot.KeyPorts, "tcp/6517"), func(p *corev1.Pod) { p.Spec.ServiceAccountName = "qb" })
	other := mkPod("other", "10.42.2.6", 1, withAnn(annot.KeyPorts, "tcp/6517"))
	r := newRig(t, cfg, granted, other)
	r.reconcile(t)
	fw := r.fw.last(t).Forwards
	if len(fw) != 2 || fw[0].Proto != "tcp" || fw[0].Port != 6517 || fw[0].Family != addr.IPv4 || fw[0].Target != tunnelAddr(t, cfg, "10.42.1.5", addr.IPv4) {
		t.Errorf("forwards: %+v", fw)
	}
}

func TestDirectModeHasNoForwardsOrVPNEgress(t *testing.T) {
	cfg := testConfig(t, "-exit=direct", "-vpn-interface=", "-dns-upstream=1.1.1.1", "-forward-allow=vpn/qb=tcp/6517")
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyPorts, "tcp/6517"), func(p *corev1.Pod) { p.Spec.ServiceAccountName = "qb" }))
	r.ex.set(exitState(true, true, 1500))
	r.reconcile(t)
	s := r.fw.last(t)
	if s.Exit != config.ExitDirect || s.ExitInterface != "" || len(s.Forwards) != 0 {
		t.Errorf("spec: %+v", s)
	}
	if rc := r.rt.cfgs[len(r.rt.cfgs)-1]; rc.Suppress {
		t.Error("a direct exit installs the suppress rule")
	}
}

func TestRouteConfig(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg)
	r.reconcile(t)
	rc := r.rt.cfgs[len(r.rt.cfgs)-1]
	if rc.Device != "eth0" || !rc.Suppress || !reflect.DeepEqual(rc.LocalCIDRs, cfg.LocalCIDRs) || !slices.Equal(rc.Families, cfg.Addr.Active()) {
		t.Errorf("route config: %+v", rc)
	}
}

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestOwnRoutesIsDerived(t *testing.T) {
	// The local CIDRs of the test configuration do not contain the discovered addresses.
	cfg := testConfig(t, "-dns-kubernetes=169.254.20.10,fd99::a")
	r := newRig(t, cfg)
	r.a.apiAddrs = []netip.Addr{netip.MustParseAddr("10.43.0.1")}
	r.a.deps.DiscoverAPIServers = func(context.Context) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.43.0.1"), netip.MustParseAddr("192.168.1.10")}, nil
	}
	if err := r.a.discoverAPIServers(r.ctx); err != nil {
		t.Fatal(err)
	}
	// The pod CIDR is the peer network of the tunnel and the home of the DNS pods.
	want := pfx("10.42.0.0/16", "169.254.20.10/32", "fd99::a/128", "10.43.0.1/32", "192.168.1.10/32")
	if got := r.a.ownRoutes(); !slices.Equal(got, want) {
		t.Errorf("ownRoutes = %v, want %v", got, want)
	}
	r.reconcile(t)
	if rc := r.rt.cfgs[len(r.rt.cfgs)-1]; !slices.Equal(rc.EgressCIDRs, want) {
		t.Errorf("route egress = %v, want %v", rc.EgressCIDRs, want)
	}
}

func TestOwnRoutesWithAPIServerCIDRs(t *testing.T) {
	cfg := testConfig(t, "-api-server-cidrs=192.168.1.0/24")
	r := newRig(t, cfg)
	r.a.apiAddrs = []netip.Addr{netip.MustParseAddr("10.43.0.1")}
	r.a.deps.DiscoverAPIServers = func(context.Context) ([]netip.Addr, error) {
		t.Error("the API server is named, nothing is read")
		return nil, nil
	}
	if err := r.a.discoverAPIServers(r.ctx); err != nil {
		t.Fatal(err)
	}
	want := pfx("192.168.1.0/24", "10.42.0.0/16", "10.43.0.10/32", "10.43.0.1/32")
	if got := r.a.ownRoutes(); !slices.Equal(got, want) {
		t.Errorf("ownRoutes = %v, want %v", got, want)
	}
}

func TestOwnRoutesHasBothPodCIDRs(t *testing.T) {
	cfg := testConfig(t, "-pod-cidr-ipv6=fd42::/56", "-dns-kubernetes=10.43.0.10")
	r := newRig(t, cfg)
	got := r.a.ownRoutes()
	for _, want := range pfx("10.42.0.0/16", "fd42::/56") {
		if !slices.Contains(got, want) {
			t.Errorf("own routes %v misses the pod CIDR %s", got, want)
		}
	}
}

func TestReplyMarkIsVPNOnly(t *testing.T) {
	r := newRig(t, testConfig(t))
	r.reconcile(t)
	if got := r.fw.last(t).ReplyMark; got != nft.ReplyMark {
		t.Errorf("vpn table reply mark = %#x, want %#x", got, nft.ReplyMark)
	}
	if rc := r.rt.cfgs[len(r.rt.cfgs)-1]; rc.ReplyMark != nft.ReplyMark {
		t.Errorf("vpn route reply mark = %#x, want %#x", rc.ReplyMark, nft.ReplyMark)
	}
	d := newRig(t, testConfig(t, "-exit=direct", "-vpn-interface="))
	d.reconcile(t)
	if got := d.fw.last(t).ReplyMark; got != 0 {
		t.Errorf("direct table reply mark = %#x, want none", got)
	}
	if rc := d.rt.cfgs[len(d.rt.cfgs)-1]; rc.ReplyMark != 0 {
		t.Errorf("direct route reply mark = %#x, want none", rc.ReplyMark)
	}
}

func TestOwnRoutesDirectMode(t *testing.T) {
	cfg := testConfig(t, "-exit=direct", "-vpn-interface=")
	r := newRig(t, cfg)
	r.a.apiAddrs = []netip.Addr{netip.MustParseAddr("10.43.0.1")}
	if got := r.a.ownRoutes(); got != nil {
		t.Errorf("direct mode own routes = %v, want none", got)
	}
}

func TestDiscoveryFailureStopsTheStart(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg)
	calls := 0
	r.a.opts.Retry = time.Millisecond
	t.Cleanup(func(old time.Duration) func() { return func() { apiDiscoveryBudget = old } }(apiDiscoveryBudget))
	apiDiscoveryBudget = 100 * time.Millisecond
	r.a.deps.DiscoverAPIServers = func(context.Context) ([]netip.Addr, error) {
		calls++
		return nil, errors.New("forbidden")
	}
	start := time.Now()
	err := r.a.discoverAPIServers(r.ctx)
	if err == nil || !strings.Contains(err.Error(), "cluster.apiServerCIDRs") || calls < 2 {
		t.Errorf("err = %v after %d reads, want the hint after several reads", err, calls)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the discovery took %v, want it bounded by the budget", d)
	}
}

func TestPeerTrafficPairs(t *testing.T) {
	cfg := testConfig(t, "-peer-traffic=namespace")
	r := newRig(t, cfg,
		mkPod("sonarr-1", "10.42.1.5", 0, withController("ReplicaSet", "sonarr-7d9f"), withAnn(annot.KeyPeers, "none")),
		mkPod("radarr-1", "10.42.2.6", 1, withController("ReplicaSet", "radarr-5b"), withAnn(annot.KeyPeers, "vpn/sonarr-1")),
		mkPod("open-1", "10.42.3.7", 2),
	)
	r.reconcile(t)
	pt := r.fw.last(t).PeerTraffic
	s := tunnelAddr(t, cfg, "10.42.1.5", addr.IPv4)
	rad := tunnelAddr(t, cfg, "10.42.2.6", addr.IPv4)
	// radarr names sonarr, so sonarr-1 may reach radarr-1: the entries list the pods
	// that may reach the receiver.
	found := false
	for _, p := range pt.Pairs {
		if p.From == s && p.To == rad {
			found = true
		}
		if p.To == s {
			t.Errorf("sonarr-1 receives from nobody, got %+v", p)
		}
	}
	if !found {
		t.Errorf("pairs: %+v", pt.Pairs)
	}
	var ns *int
	for i, g := range pt.Groups {
		if g.Scope == annot.ScopeNamespace && g.Name == "vpn" {
			ns = &i
			if slices.Contains(g.Receivers, s) {
				t.Errorf("the namespace group receives into sonarr-1: %+v", g)
			}
			if !slices.Contains(g.Receivers, tunnelAddr(t, cfg, "10.42.3.7", addr.IPv4)) {
				t.Errorf("open-1 is no receiver of the namespace group: %+v", g)
			}
		}
	}
	if ns == nil {
		t.Errorf("groups: %+v", pt.Groups)
	}
}

func TestRunWithStopsAndKeepsTheTable(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		// The fakes cannot open the control sockets on the fake addresses, the
		// listeners fail and the retry keeps running.
		done <- RunWith(ctx, cfg, Deps{
			Clientset: r.cs, Tunnel: r.tun, Firewall: r.fw, Router: r.rt, Exit: r.ex, Pod: r.link,
		}, Options{Debounce: time.Millisecond, Retry: 10 * time.Millisecond})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.fw.mu.Lock()
		peers := len(r.fw.specs) > 0 && len(r.fw.specs[len(r.fw.specs)-1].Peers) > 0
		r.fw.mu.Unlock()
		if peers {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("RunWith: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunWith did not stop")
	}
	r.tun.mu.Lock()
	defer r.tun.mu.Unlock()
	if len(r.tun.peers) != 1 {
		t.Errorf("shutdown removed the peers: %v", r.tun.peers)
	}
}

func TestTunnelMTU(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		linkMTU  int
		exitMTU  int
		want     int
		families []addr.Family
	}{
		{"exit MTU caps", nil, 1500, 1320, 1320, []addr.Family{addr.IPv4, addr.IPv6}},
		{"the device caps", nil, 1400, 1500, 1372, []addr.Family{addr.IPv4, addr.IPv6}},
		{"tunnel-mtu replaces the exit MTU", []string{"-tunnel-mtu=1300"}, 1500, 1420, 1300, []addr.Family{addr.IPv4, addr.IPv6}},
		{"vxlan overhead", []string{"-tunnel-driver=vxlan"}, 1400, 1500, 1350, []addr.Family{addr.IPv4, addr.IPv6}},
		{"direct mode ignores the exit MTU", []string{"-exit=direct", "-vpn-interface=", "-dns-upstream=1.1.1.1"}, 1500, 1200, 1472, []addr.Family{addr.IPv4, addr.IPv6}},
		{"IPv6 needs 1280", []string{"-tunnel-driver=gue"}, 1300, 1500, 1268, []addr.Family{addr.IPv4}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t, tt.args...)
			r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
			r.link.info.MTU = tt.linkMTU
			r.ex.set(exitState(true, true, tt.exitMTU))
			r.reconcile(t)
			gc := r.tun.lastSetup(t)
			if gc.MTU != tt.want || !reflect.DeepEqual(gc.Families, tt.families) {
				t.Errorf("mtu %d families %v, want %d %v", gc.MTU, gc.Families, tt.want, tt.families)
			}
		})
	}
}

// A family the exit cannot serve is withdrawn from the firewall and returns with
// the exit. The tunnel keeps carrying both, so no peer is rebuilt.
func TestFamilyWithdrawal(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	r.reconcile(t)
	if !r.fw.last(t).IPv6Available {
		t.Fatal("IPv6 is not available with both families")
	}

	r.ex.set(exitState(true, false, 1320))
	r.reconcile(t)
	if r.fw.last(t).IPv6Available {
		t.Error("IPv6 is still available without an IPv6 exit")
	}

	r.ex.set(exitState(true, true, 1320))
	r.reconcile(t)
	if !r.fw.last(t).IPv6Available {
		t.Error("IPv6 did not return with the exit")
	}
	if len(r.tun.setups) != 1 {
		t.Errorf("SetupGateway ran %d times", len(r.tun.setups))
	}
}

// The control server answers only after the first reconcile applied the firewall,
// so a client that learns the gateway IPs finds the tunnel ports open. The answer
// holds the shared digest and the pod IPs, IPv4 first.
func TestPublishesTheGatewayConfig(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	if r.a.published.Load() != nil {
		t.Fatal("the gateway answers before the first reconcile")
	}
	r.link.info.Addrs = []netip.Addr{netip.MustParseAddr("fd00::1"), gatewayPodIP}
	r.reconcile(t)
	got := r.a.published.Load()
	if got == nil {
		t.Fatal("the gateway does not answer after the reconcile")
	}
	want := control.Config{
		ConfigDigest: cfg.Flags.Digest(cfg.Version),
		WireDigest:   cfg.Flags.WireDigest(),
		GatewayIPs:   []netip.Addr{gatewayPodIP, netip.MustParseAddr("fd00::1")},
	}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("config %+v, want %+v", *got, want)
	}
	if r.fw.last(t).ControlPort != control.Port {
		t.Errorf("control port %d in the firewall", r.fw.last(t).ControlPort)
	}
}

// A failed firewall apply publishes nothing.
func TestNothingIsPublishedBeforeTheFirewall(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0))
	r.fw.err = errors.New("nft failed")
	if err := r.a.reconcile(); err == nil {
		t.Fatal("a failed firewall is not reported")
	}
	if r.a.published.Load() != nil {
		t.Error("the gateway answers with a firewall that was not applied")
	}
}

// The input chain drops a reply of a connection that began before the table, so
// the table is loaded before the first request to the API server.
func TestFirewallLoadsBeforeTheAPIIsUsed(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg)
	r.log.take()
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("*", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		r.log.add("api %s", a.GetVerb())
		return false, nil, nil
	})
	cs.PrependWatchReactor("*", func(k8stesting.Action) (bool, watch.Interface, error) {
		r.log.add("api watch")
		return false, nil, nil
	})
	a, err := newAgent(cfg, Deps{
		Clientset: cs, Tunnel: r.tun, Firewall: r.fw, Router: r.rt, Exit: r.ex, Pod: r.link,
	}, Options{ControlListen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	if err := a.start(ctx, &wg); err != nil {
		t.Fatal(err)
	}
	log := r.log.take()
	nftAt, apiAt := indexOf(log, "nft "), indexOf(log, "api ")
	if nftAt < 0 || apiAt < 0 || nftAt > apiAt {
		t.Fatalf("the firewall must load before the first API request: %v", log)
	}
	specs := r.fw.specs
	if len(specs) == 0 || len(specs[0].Peers) != 0 {
		t.Fatalf("the table before the first reconcile has peers: %+v", specs)
	}
	if len(specs[0].TunnelPorts) == 0 {
		t.Error("the table before the first reconcile has no tunnel ports")
	}
	if _, err := nft.RenderGateway(specs[0]); err != nil {
		t.Errorf("the table before the first reconcile does not render: %v", err)
	}
}
