// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/api"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/exit"
	"github.com/Ruakij/podexit/internal/tunnel"
)

func TestReconcileBuildsPeers(t *testing.T) {
	cfg := testConfig(t)
	dig := digestOf(cfg)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig)),
		mkPod("b", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig)),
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
	// The pod without the sidecar is no peer, but it may reach the control port.
	wantIPs := []netip.Addr{netip.MustParseAddr("10.42.1.5"), netip.MustParseAddr("10.42.2.6"), netip.MustParseAddr("10.42.3.7")}
	if !reflect.DeepEqual(spec.PodIPs, wantIPs) {
		t.Errorf("pod IPs %v, want %v", spec.PodIPs, wantIPs)
	}
	if spec.Exit != config.ExitVPN || spec.ExitInterface != "wg0" || spec.DNSPort != DNSPort || spec.ControlPort != api.ControlPort || !spec.IPv6Available || !spec.MSSClamp {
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
	dig := digestOf(cfg)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig)),
		mkPod("b", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig)),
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
	dig := digestOf(cfg)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig)),
		mkPod("b", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig)),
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
	dig := digestOf(cfg)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig)),
		mkPod("b", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig)),
	)
	r.reconcile(t)
	r.log.take()
	if got := hello(r, "10.42.2.6"); got.Status != api.StatusOK {
		t.Fatalf("hello of b: %+v", got)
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
	if got := hello(r, "10.42.2.6"); got.Status != api.StatusUnknown {
		t.Errorf("hello of the deleted pod: %+v", got)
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
	dig := digestOf(cfg)
	now := metav1.Now()
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig), func(p *corev1.Pod) { p.DeletionTimestamp = &now }),
	)
	r.reconcile(t)
	if len(r.tun.peers) != 1 || len(r.fw.last(t).Peers) != 1 {
		t.Fatalf("peers %v spec %v", r.tun.peers, r.fw.last(t).Peers)
	}
	if got := hello(r, "10.42.1.5"); got.Status != api.StatusOK {
		t.Errorf("hello of the terminating pod: %+v", got)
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

func TestHelloStatuses(t *testing.T) {
	cfg := testConfig(t)
	dig := digestOf(cfg)
	first, _, _ := cfg.Addr.StaticRange(addr.IPv4)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig), withAnn(annot.KeyIPv4, first.String())),
		mkPod("loser", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig), withAnn(annot.KeyIPv4, first.String())),
		// A stale digest still works: only a protocol version below the minimum is stale.
		mkPod("old", "10.42.3.7", 2, withAnn(annot.KeyInjected, "0000")),
	)
	if got := hello(r, "10.42.1.5"); got.Status != api.StatusUnknown || got.InstanceID != "inst" {
		t.Errorf("before the first reconcile: %+v", got)
	}
	r.reconcile(t)

	ok := hello(r, "10.42.1.5")
	if ok.Status != api.StatusOK {
		t.Fatalf("a: %+v", ok)
	}
	if err := ok.Validate(); err != nil {
		t.Errorf("the reply does not validate: %v", err)
	}
	if ok.Pod.IPv4 != first || ok.Gateway.IPv4 != cfg.Addr.Gateway(addr.IPv4) || ok.Driver != "fou" || ok.MTU != 1320 || ok.Outer != addr.IPv4 ||
		!reflect.DeepEqual(ok.Families, []addr.Family{addr.IPv4, addr.IPv6}) || ok.GatewayVersion != "test" || ok.ParamsDigest == "" {
		t.Errorf("reply: %+v", ok)
	}
	if !reflect.DeepEqual(ok.DNS, []netip.Addr{cfg.Addr.Gateway(addr.IPv4), cfg.Addr.Gateway(addr.IPv6)}) || len(ok.Ports) != 2 {
		t.Errorf("dns %v ports %v", ok.DNS, ok.Ports)
	}

	if got := hello(r, "10.42.2.6"); got.Status != api.StatusCollision || got.Message == "" {
		t.Errorf("loser: %+v", got)
	}
	if got := hello(r, "10.42.3.7"); got.Status != api.StatusOK {
		t.Errorf("a pod with a stale digest: %+v", got)
	}
	if got := hello(r, "10.42.8.8"); got.Status != api.StatusUnknown {
		t.Errorf("unknown source: %+v", got)
	}
}

func TestEchoOnlyOverTheTunnel(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
	r.reconcile(t)
	pod := netip.MustParseAddr("10.42.1.5")
	if r.a.handler.HandleEcho(pod, &api.Echo{}) != nil {
		t.Error("an echo from the pod IP is answered")
	}
	if r.a.handler.HandleEcho(netip.MustParseAddr("198.18.9.9"), &api.Echo{}) != nil {
		t.Error("an echo from an unknown tunnel address is answered")
	}
	got := r.a.handler.HandleEcho(tunnelAddr(t, cfg, "10.42.1.5", addr.IPv4), &api.Echo{})
	if got == nil || got.InstanceID != "inst" || got.ParamsDigest != hello(r, "10.42.1.5").ParamsDigest {
		t.Errorf("echo: %+v", got)
	}
}

// The hello reply carries a nonce that every echo reply repeats. It differs per
// pod and, with another key, per gateway process, and is stable across reconciles,
// so no table of nonces is needed.
func TestNonceBindsHelloAndEcho(t *testing.T) {
	cfg := testConfig(t)
	dig := digestOf(cfg)
	pods := []*corev1.Pod{
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig)),
		mkPod("b", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig)),
	}
	r := newRig(t, cfg, pods...)
	r.reconcile(t)
	a, b := hello(r, "10.42.1.5"), hello(r, "10.42.2.6")
	if len(a.Nonce) != 2*api.NonceBytes || a.Nonce == b.Nonce {
		t.Fatalf("nonces %q and %q", a.Nonce, b.Nonce)
	}
	for _, f := range []addr.Family{addr.IPv4, addr.IPv6} {
		if e := r.a.handler.HandleEcho(tunnelAddr(t, cfg, "10.42.1.5", f), &api.Echo{}); e == nil || e.Nonce != a.Nonce {
			t.Errorf("echo reply over %s: %+v, want nonce %s", f, e, a.Nonce)
		}
	}
	if e := r.a.handler.HandleEcho(tunnelAddr(t, cfg, "10.42.2.6", addr.IPv4), &api.Echo{}); e == nil || e.Nonce != b.Nonce {
		t.Errorf("echo reply of the other pod: %+v, want nonce %s", e, b.Nonce)
	}
	// A new reconcile keeps the nonce.
	r.a.kick()
	r.reconcile(t)
	if got := hello(r, "10.42.1.5"); got.Nonce != a.Nonce {
		t.Errorf("nonce after a reconcile %s, want %s", got.Nonce, a.Nonce)
	}

	// Another process of the gateway has another key, hence another nonce.
	r2 := newRig(t, cfg, pods...)
	r2.a.opts.NonceKey = []byte("another key of the gateway start")
	r2.reconcile(t)
	if got := hello(r2, "10.42.1.5"); got.Nonce == a.Nonce {
		t.Error("two gateway processes hand out the same nonce")
	}
	// A hello reply without status ok carries none.
	if got := hello(r, "10.42.9.9"); got.Nonce != "" {
		t.Errorf("nonce for an unknown pod: %+v", got)
	}
}

// A family the exit cannot serve is withdrawn from the replies and the firewall,
// and returns with the exit. The parameters digest stays, so no client rebuilds.
func TestFamilyWithdrawal(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
	r.reconcile(t)
	both := hello(r, "10.42.1.5")
	if !reflect.DeepEqual(both.Families, []addr.Family{addr.IPv4, addr.IPv6}) || !r.fw.last(t).IPv6Available {
		t.Fatalf("both families: %+v", both)
	}

	r.ex.set(exitState(true, false, 1320))
	r.reconcile(t)
	got := hello(r, "10.42.1.5")
	if !reflect.DeepEqual(got.Families, []addr.Family{addr.IPv4}) || r.fw.last(t).IPv6Available || got.ParamsDigest != both.ParamsDigest {
		t.Errorf("IPv6 withdrawn: %+v", got)
	}
	if e := r.a.handler.HandleEcho(tunnelAddr(t, cfg, "10.42.1.5", addr.IPv4), &api.Echo{}); !reflect.DeepEqual(e.Families, []addr.Family{addr.IPv4}) {
		t.Errorf("echo families %v", e.Families)
	}

	r.ex.set(exitState(true, true, 1320))
	r.reconcile(t)
	if got := hello(r, "10.42.1.5"); !reflect.DeepEqual(got.Families, []addr.Family{addr.IPv4, addr.IPv6}) || !r.fw.last(t).IPv6Available {
		t.Errorf("IPv6 returned: %+v", got)
	}

	// Without any usable family both are withdrawn, so no client builds a tunnel
	// into a closed exit.
	r.ex.set(exitState(false, false, 1320))
	r.reconcile(t)
	if got := hello(r, "10.42.1.5"); got.Status == api.StatusOK || len(got.Families) != 0 || r.fw.last(t).IPv6Available {
		t.Errorf("no exit: %+v", got)
	}
	if e := r.a.handler.HandleEcho(tunnelAddr(t, cfg, "10.42.1.5", addr.IPv4), &api.Echo{}); len(e.Families) != 0 {
		t.Errorf("echo families %v", e.Families)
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
		{"vpn-mtu replaces the exit MTU", []string{"-vpn-mtu=1300"}, 1500, 1420, 1300, []addr.Family{addr.IPv4, addr.IPv6}},
		{"vxlan overhead", []string{"-tunnel-driver=vxlan"}, 1400, 1500, 1350, []addr.Family{addr.IPv4, addr.IPv6}},
		{"direct mode ignores the exit MTU", []string{"-exit=direct", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports=", "-dns-upstream=1.1.1.1"}, 1500, 1200, 1472, []addr.Family{addr.IPv4, addr.IPv6}},
		{"IPv6 needs 1280", []string{"-tunnel-driver=gue"}, 1300, 1500, 1268, []addr.Family{addr.IPv4}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t, tt.args...)
			r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
			r.link.info.MTU = tt.linkMTU
			r.ex.set(exitState(true, true, tt.exitMTU))
			r.reconcile(t)
			got := hello(r, "10.42.1.5")
			if got.Status != api.StatusOK || got.MTU != tt.want || !reflect.DeepEqual(got.Families, tt.families) {
				t.Errorf("mtu %d families %v, want %d %v (%+v)", got.MTU, got.Families, tt.want, tt.families, got)
			}
			if err := got.Validate(); err != nil {
				t.Error(err)
			}
		})
	}
}

// The tunnel is set up again, and every peer added again, when the MTU changes.
func TestMTUChangeRebuildsPeers(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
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
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
	r.reconcile(t)
	down := exit.State{Interface: "wg0"}
	r.ex.set(down)
	r.reconcile(t)
	if got := r.a.handler.snap.Load().mtu; got != 1320 {
		t.Errorf("mtu %d after the interface vanished", got)
	}
}

// Ready follows the last pass and the exit: a failed pass or a vpn exit that
// serves no family is not ready, and it recovers with the next good pass.
func TestReadinessFollowsReconcileAndExit(t *testing.T) {
	cfg := testConfig(t)
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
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
	cfg := testConfig(t, "-exit=direct", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports=", "-dns-upstream=1.1.1.1")
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
	r.ex.set(exit.State{})
	r.reconcile(t)
	if !r.a.ready.Load() {
		t.Error("not ready in direct mode")
	}
}

func TestFailedAddKeepsThePodOutOfTheFirewall(t *testing.T) {
	cfg := testConfig(t)
	dig := digestOf(cfg)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig)),
		mkPod("b", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig)),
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
	if got := hello(r, "10.42.2.6"); got.Status == api.StatusOK {
		t.Errorf("hello of a pod without a tunnel: %+v", got)
	}
	// The next pass repairs it.
	delete(r.tun.failAdd, netip.MustParseAddr("10.42.2.6"))
	r.reconcile(t)
	if got := hello(r, "10.42.2.6"); got.Status != api.StatusOK {
		t.Errorf("after the repair: %+v", got)
	}
}

// Only a failure of the gateway as a whole takes it out of the Service. The error
// of a single pod is retried, and the pods that work keep their tunnels.
func TestReadinessCountsOnlyGlobalFailures(t *testing.T) {
	cfg := testConfig(t)
	dig := digestOf(cfg)
	r := newRig(t, cfg,
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig)),
		mkPod("b", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig)),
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
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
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

func TestFindingsBecomeEventsOnce(t *testing.T) {
	cfg := testConfig(t)
	dig := digestOf(cfg)
	r := newRig(t, cfg, mkPod("bad", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig), withAnn(annot.KeyIPv4, "not-an-address")))
	r.reconcile(t)
	r.reconcile(t)
	if got := r.events.reasons("vpn/bad"); !reflect.DeepEqual(got, []string{"InvalidAnnotation"}) {
		t.Errorf("events %v", got)
	}
}

func TestForwardsNeedAGrant(t *testing.T) {
	cfg := testConfig(t, "-forward-allow=vpn/qb=tcp/6517+udp/6517")
	dig := digestOf(cfg)
	granted := mkPod("granted", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig), withAnn(annot.KeyPorts, "tcp/6517"), func(p *corev1.Pod) { p.Spec.ServiceAccountName = "qb" })
	other := mkPod("other", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig), withAnn(annot.KeyPorts, "tcp/6517"))
	r := newRig(t, cfg, granted, other)
	r.reconcile(t)
	fw := r.fw.last(t).Forwards
	if len(fw) != 2 || fw[0].Proto != "tcp" || fw[0].Port != 6517 || fw[0].Family != addr.IPv4 || fw[0].Target != tunnelAddr(t, cfg, "10.42.1.5", addr.IPv4) {
		t.Errorf("forwards: %+v", fw)
	}
	if got := r.events.reasons("vpn/other"); !reflect.DeepEqual(got, []string{"PortNotGranted"}) {
		t.Errorf("events of the pod without a grant: %v", got)
	}
}

func TestDirectModeHasNoForwardsOrVPNEgress(t *testing.T) {
	cfg := testConfig(t, "-exit=direct", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports=", "-dns-upstream=1.1.1.1", "-forward-allow=vpn/qb=tcp/6517")
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg)), withAnn(annot.KeyPorts, "tcp/6517"), func(p *corev1.Pod) { p.Spec.ServiceAccountName = "qb" }))
	r.ex.set(exitState(true, true, 1500))
	r.reconcile(t)
	s := r.fw.last(t)
	if s.Exit != config.ExitDirect || s.ExitInterface != "" || len(s.VPNEndpoints) != 0 || len(s.Forwards) != 0 {
		t.Errorf("spec: %+v", s)
	}
	if got := r.events.reasons("vpn/a"); !reflect.DeepEqual(got, []string{"PortsIgnored"}) {
		t.Errorf("events %v", got)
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

func TestPeerTrafficPairs(t *testing.T) {
	cfg := testConfig(t, "-peer-traffic=namespace")
	dig := digestOf(cfg)
	r := newRig(t, cfg,
		mkPod("sonarr-1", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig), withController("ReplicaSet", "sonarr-7d9f"), withAnn(annot.KeyPeers, "none")),
		mkPod("radarr-1", "10.42.2.6", 1, withAnn(annot.KeyInjected, dig), withController("ReplicaSet", "radarr-5b"), withAnn(annot.KeyPeers, "vpn/sonarr-1")),
		mkPod("open-1", "10.42.3.7", 2, withAnn(annot.KeyInjected, dig)),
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
	r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		// The fakes cannot open the control sockets on the fake addresses, the
		// listeners fail and the retry keeps running.
		done <- RunWith(ctx, cfg, Deps{
			Clientset: r.cs, Tunnel: r.tun, Firewall: r.fw, Router: r.rt, Exit: r.ex, Pod: r.link, Events: r.events,
		}, Options{Debounce: time.Millisecond, Retry: 10 * time.Millisecond, InstanceID: "x"})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.fw.mu.Lock()
		n := len(r.fw.specs)
		r.fw.mu.Unlock()
		if n > 0 {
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

// The hello reply names the VNI for vxlan only, and the params digest follows it.
func TestHelloCarriesTheVXLANID(t *testing.T) {
	reply := func(args ...string) *api.HelloReply {
		cfg := testConfig(t, args...)
		r := newRig(t, cfg, mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyInjected, digestOf(cfg))))
		r.reconcile(t)
		got := hello(r, "10.42.1.5")
		if got.Status != api.StatusOK {
			t.Fatalf("%v: %+v", args, got)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return got
	}
	a := reply("-tunnel-driver=vxlan", "-vxlan-id=77")
	if a.VXLANID != 77 {
		t.Errorf("VXLANID = %d, want 77", a.VXLANID)
	}
	if b := reply("-tunnel-driver=vxlan", "-vxlan-id=78"); b.VXLANID != 78 || b.ParamsDigest == a.ParamsDigest {
		t.Errorf("another VNI: %d, digest %s and %s", b.VXLANID, b.ParamsDigest, a.ParamsDigest)
	}
	if got := reply("-vxlan-id=77"); got.VXLANID != 0 {
		t.Errorf("fou reply carries VXLANID %d", got.VXLANID)
	}
}
