// SPDX-License-Identifier: GPL-3.0-only

// Package gateway is the gateway agent. It watches the pods of the routed
// namespaces, derives the peer table from them and keeps the tunnel devices, the
// nftables table, the routes, the control server and the DNS forwarder equal to it.
//
// Every reconcile derives the whole wanted state from the pod cache and the exit
// state and compares it with the kernel, so a missed event or a restart changes
// nothing: the same pass repairs it.
package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/api"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/dns"
	"github.com/Ruakij/podexit/internal/exit"
	"github.com/Ruakij/podexit/internal/inject"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
)

const (
	// DNSPort is the port of the DNS forwarder. nft redirects port 53 of the tunnel
	// addresses there, since the VPN client container holds port 53 of the pod.
	DNSPort = 5353

	defaultDebounce = 200 * time.Millisecond
	defaultRetry    = 5 * time.Second
	defaultInterval = time.Minute

	// minMTU is the smallest MTU a hello reply may carry.
	minMTU = 576
)

// Firewall applies the nftables table of the gateway.
type Firewall interface {
	Apply(spec nft.GatewaySpec) error
}

// Router is the part of route.Router the gateway uses.
type Router interface {
	ReconcileGateway(cfg route.GatewayConfig) error
	CheckRoutesVia(dev string, ip netip.Addr) error
	FlushConntrack(a netip.Addr) (uint, error)
}

var _ Router = (*route.Router)(nil)

// ExitWatcher is the part of exit.Watcher the gateway uses.
type ExitWatcher interface {
	State() exit.State
	Events() <-chan exit.Event
	Run(ctx context.Context) error
}

// LinkInfo is what the gateway needs to know about the pod network device.
type LinkInfo struct {
	MTU int
	// Addrs are the global unicast addresses, the pod IPs.
	Addrs []netip.Addr
}

// Link reads the pod network device.
type Link interface {
	Info() (LinkInfo, error)
}

// Events records the warning events the pod authors see.
type Events interface {
	Event(object runtime.Object, eventtype, reason, message string)
}

// Deps are the parts of the gateway that touch the outside. Tests replace them.
type Deps struct {
	Clientset kubernetes.Interface
	Tunnel    tunnel.Driver
	Firewall  Firewall
	Router    Router
	Exit      ExitWatcher
	Pod       Link
	// Events may be nil, then findings are only logged.
	Events Events
	// Digest reads the digest of the webhook. nil switches eviction off.
	Digest DigestFunc
	// VXLANDevice is the one gateway device of the vxlan driver, empty for the
	// others. The firewall matches the tunnel traffic by it.
	VXLANDevice string
	// APIServers are the addresses of the API server, which must route via the pod
	// network device in vpn mode.
	APIServers []netip.Addr
	// Close releases the handles of the parts above. It runs once the agent has
	// stopped.
	Close func()
}

// Options are the timings and test hooks of the agent.
type Options struct {
	// Debounce is the quiet time that merges a burst of changes into one reconcile.
	Debounce time.Duration
	// Retry is the wait after a failed reconcile.
	Retry time.Duration
	// Interval is the period of the reconcile that repairs drift without an event.
	Interval time.Duration
	// InstanceID identifies this agent start, random if empty.
	InstanceID string
	// NonceKey keys the per-peer nonces of the control protocol, random if empty.
	// It stays in memory, so a restarted gateway hands out other nonces and every
	// client says hello again.
	NonceKey []byte
}

func (o Options) withDefaults() Options {
	if o.Debounce <= 0 {
		o.Debounce = defaultDebounce
	}
	if o.Retry <= 0 {
		o.Retry = defaultRetry
	}
	if o.Interval <= 0 {
		o.Interval = defaultInterval
	}
	if o.InstanceID == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		o.InstanceID = hex.EncodeToString(b[:])
	}
	if len(o.NonceKey) == 0 {
		o.NonceKey = make([]byte, 32)
		_, _ = rand.Read(o.NonceKey)
	}
	return o
}

// Run runs the gateway agent in the network namespace of the process until ctx
// ends. On shutdown it stops serving and keeps the nftables table, so the pod
// stays closed while it restarts.
func Run(ctx context.Context, cfg *config.ResolvedGateway) error {
	deps, err := newSystemDeps(cfg)
	if err != nil {
		return err
	}
	defer deps.Close()
	return RunWith(ctx, cfg, deps, Options{})
}

// RunWith runs the agent with the given parts. The sockets it opens belong to the
// network namespace of the calling thread, so a caller that works in another
// namespace locks its thread into it first and calls RunWith from that goroutine.
func RunWith(ctx context.Context, cfg *config.ResolvedGateway, deps Deps, opts Options) error {
	a, err := newAgent(cfg, deps, opts)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	// The goroutines of the agent end with ctx, so cancel comes first.
	defer func() {
		cancel()
		wg.Wait()
	}()
	if err := a.start(ctx, &wg); err != nil {
		return err
	}
	a.loop(ctx)
	return nil
}

type problemKey struct {
	pod, uid, reason string
}

// Agent holds the state of one gateway process.
type Agent struct {
	cfg  *config.ResolvedGateway
	deps Deps
	opts Options

	// digest is the sidecar digest this gateway expects.
	digest string
	// namer names the gateway devices of a peer, nil for the vxlan driver.
	namer tunnel.PeerDeviceNamer

	handler *handler
	dir     *directory
	watch   *podWatch
	ctrl    *control.Server
	dns     *dns.Server
	health  *healthServer

	trigger chan struct{}
	ready   atomic.Bool

	// bypassed is the state of the eviction guard that was last logged. It belongs
	// to the eviction loop.
	bypassed map[string]bool

	// The fields below belong to the reconcile.
	setup      *setupKey
	exitServes bool
	exitMTU    int
	reported   map[problemKey]string
	prevAvail  map[addr.Family]string
}

// setupKey is what SetupGateway depends on. A change runs it again and re-adds
// every peer, since the devices carry the MTU.
type setupKey struct {
	mtu      int
	families string
	own      netip.Addr
}

func newAgent(cfg *config.ResolvedGateway, deps Deps, opts Options) (*Agent, error) {
	if cfg == nil || deps.Clientset == nil || deps.Tunnel == nil || deps.Firewall == nil ||
		deps.Router == nil || deps.Exit == nil || deps.Pod == nil {
		return nil, errors.New("gateway: incomplete configuration or dependencies")
	}
	opts = opts.withDefaults()
	a := &Agent{
		cfg: cfg, deps: deps, opts: opts,
		digest:    inject.Digest(inject.Config{Version: cfg.Version, Client: cfg.Flags.ClientArgs, Addr: cfg.Addr}),
		handler:   &handler{instance: opts.InstanceID, version: cfg.Version},
		dir:       &directory{},
		trigger:   make(chan struct{}, 1),
		bypassed:  map[string]bool{},
		reported:  map[problemKey]string{},
		prevAvail: map[addr.Family]string{},
	}
	if n, ok := deps.Tunnel.(tunnel.PeerDeviceNamer); ok {
		a.namer = n
	}
	w, err := newPodWatch(deps.Clientset, cfg.Namespaces, 0, a.kick)
	if err != nil {
		return nil, err
	}
	a.watch = w
	return a, nil
}

// kick asks for a reconcile. Requests during a pending one merge.
func (a *Agent) kick() {
	select {
	case a.trigger <- struct{}{}:
	default:
	}
}

// start brings up everything that serves and runs the preflight checks. The
// listening sockets are opened by the calling goroutine.
func (a *Agent) start(ctx context.Context, wg *sync.WaitGroup) error {
	cfg := a.cfg
	if err := a.deps.Tunnel.Check(cfg.Tunnel); err != nil {
		return fmt.Errorf("tunnel driver %s: %w", cfg.Flags.TunnelDriver, err)
	}

	ctrl, err := control.NewServer(control.ServerConfig{InstanceID: a.opts.InstanceID, GatewayVersion: cfg.Version}, a.handler)
	if err != nil {
		return err
	}
	a.ctrl = ctrl
	kube := make([]netip.AddrPort, len(cfg.DNSKubernetes))
	for i, ip := range cfg.DNSKubernetes {
		kube[i] = netip.AddrPortFrom(ip, 53)
	}
	a.dns, err = dns.New(ctx, dns.Config{
		Addr:              cfg.Addr,
		Directory:         a.dir,
		Zone:              cfg.Flags.DNSZone,
		LocalDomains:      slices.Clone(cfg.Flags.DNSLocalDomains),
		Kubernetes:        kube,
		KubernetesReverse: cfg.KubernetesReverse,
		Upstream:          cfg.DNSUpstream,
	})
	if err != nil {
		return err
	}
	if cfg.Flags.HealthListen != "" {
		a.health, err = newHealthServer(cfg.Flags.HealthListen, a.ready.Load)
		if err != nil {
			return fmt.Errorf("health server: %w", err)
		}
	}

	spawn := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}
	spawn(func() {
		if err := ctrl.Run(ctx); err != nil {
			klog.ErrorS(err, "control server stopped")
		}
	})
	spawn(func() {
		if err := a.deps.Exit.Run(ctx); err != nil && ctx.Err() == nil {
			klog.ErrorS(err, "exit watcher stopped")
		}
	})
	spawn(func() { a.dns.Wait() })
	if a.health != nil {
		spawn(func() { a.health.run(ctx) })
	}

	a.watch.start(ctx)
	if !a.watch.waitSynced(ctx) {
		return ctx.Err()
	}
	if err := a.preflight(); err != nil {
		return err
	}
	if cfg.Flags.EvictStale && a.deps.Digest != nil {
		spawn(func() { a.evictLoop(ctx) })
	}
	return nil
}

// preflight refuses to start when the routing cannot work: the local CIDRs must
// carry the cluster traffic over the pod network device, the API server above all.
// In vpn mode the VPN client owns the default route, so a CIDR missing from the
// list sends the API traffic into the VPN.
func (a *Agent) preflight() error {
	if err := a.deps.Router.ReconcileGateway(a.routeConfig()); err != nil {
		return fmt.Errorf("routes: %w", err)
	}
	if a.cfg.Exit != config.ExitVPN {
		return nil
	}
	for _, ip := range a.deps.APIServers {
		if err := a.deps.Router.CheckRoutesVia(nft.DefaultPodInterface, ip); err != nil {
			return fmt.Errorf("the API server %s does not route via %s, add its range to -local-cidrs: %w", ip, nft.DefaultPodInterface, err)
		}
	}
	return nil
}

func (a *Agent) routeConfig() route.GatewayConfig {
	return route.GatewayConfig{
		Device:     nft.DefaultPodInterface,
		LocalCIDRs: a.cfg.LocalCIDRs,
		Suppress:   a.cfg.Exit == config.ExitVPN,
		Families:   a.cfg.Addr.Active(),
	}
}

// loop reconciles until ctx ends: on pod changes, exit changes, the periodic tick
// and after a failure.
func (a *Agent) loop(ctx context.Context) {
	tick := time.NewTicker(a.opts.Interval)
	defer tick.Stop()
	exitEvents := a.deps.Exit.Events()
	var retry <-chan time.Time
	a.kick()
	for {
		select {
		case <-ctx.Done():
			klog.InfoS("gateway stopping, the nft table stays")
			return
		case <-a.trigger:
		case <-exitEvents:
		case <-tick.C:
		case <-retry:
		}
		// A burst of changes becomes one reconcile. What arrives before the drain
		// is covered by the reconcile, what arrives later queues the next one.
		t := time.NewTimer(a.opts.Debounce)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	drain:
		for {
			select {
			case <-a.trigger:
			case <-exitEvents:
			default:
				break drain
			}
		}
		retry = nil
		if err := a.reconcile(); err != nil {
			klog.ErrorS(err, "reconcile failed, retrying", "after", a.opts.Retry)
			retry = time.After(a.opts.Retry)
		}
	}
}

// setReady publishes the readiness and logs its changes.
func (a *Agent) setReady(ready bool, why string) {
	if a.ready.Swap(ready) == ready {
		return
	}
	if ready {
		klog.InfoS("gateway ready")
	} else {
		klog.InfoS("gateway not ready", "reason", why)
	}
}

// ownAddr returns the pod IP of family f.
func ownAddr(addrs []netip.Addr, f addr.Family) (netip.Addr, bool) {
	for _, a := range addrs {
		if addr.FamilyOf(a) == f {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// tunnelMTU is min(pod device MTU - overhead, exit MTU). The exit MTU is the
// -vpn-mtu cap or the MTU of the exit interface, remembered while the interface is
// away so a VPN flap does not change the MTU of every client.
func (a *Agent) tunnelMTU(linkMTU int, st exit.State) (int, error) {
	overhead, err := tunnel.OverheadOf(a.cfg.Flags.TunnelDriver, a.cfg.OuterFamily)
	if err != nil {
		return 0, err
	}
	mtu := linkMTU - overhead
	if st.MTU > 0 {
		a.exitMTU = st.MTU
	}
	if a.cfg.Exit == config.ExitVPN {
		limit := a.exitMTU
		if a.cfg.VPNMTU > 0 {
			limit = a.cfg.VPNMTU
		}
		if limit > 0 && limit < mtu {
			mtu = limit
		}
	}
	if mtu < minMTU {
		return 0, fmt.Errorf("the tunnel MTU %d (device MTU %d, overhead %d) is below %d", mtu, linkMTU, overhead, minMTU)
	}
	return mtu, nil
}

// families works out which inner families the tunnel carries and which the exit
// offers right now.
//
// IPv6 needs an MTU of 1280, so a smaller one makes the tunnel carry IPv4 only.
// A carried family the exit cannot serve is withdrawn: the hello reply leaves it
// out, so clients stop routing it into the tunnel and its traffic stays dropped.
// If the exit serves none, both are withdrawn, so no client works against a closed
// exit and the rules drop every tunnel packet that does not leave through it.
func (a *Agent) families(mtu int, st exit.State) (carried, avail []addr.Family) {
	for _, f := range a.cfg.Addr.Active() {
		if f == addr.IPv6 && mtu < tunnel.MinIPv6MTU {
			a.note(f, fmt.Sprintf("the tunnel MTU %d is below %d", mtu, tunnel.MinIPv6MTU))
			continue
		}
		carried = append(carried, f)
	}
	for _, f := range carried {
		if st.Usable(f) {
			avail = append(avail, f)
		}
	}
	for _, f := range carried {
		if slices.Contains(avail, f) {
			a.note(f, "")
		} else {
			a.note(f, st.Reason(f))
		}
	}
	return carried, avail
}

// note logs the change of the availability of family f. reason is empty while f is
// carried and available.
func (a *Agent) note(f addr.Family, reason string) {
	prev, seen := a.prevAvail[f]
	if seen && prev == reason {
		return
	}
	a.prevAvail[f] = reason
	switch {
	case reason != "":
		klog.Warningf("%s is withdrawn from the tunnel: %s", f, reason)
	case seen:
		klog.InfoS("family is available in the tunnel again", "family", f.String())
	}
}

// trim returns the peers restricted to the carried families. A peer without any
// carried family has no tunnel and drops out.
func trim(peers []*Peer, carried []addr.Family) []*Peer {
	out := make([]*Peer, 0, len(peers))
	for _, p := range peers {
		c := *p
		if !slices.Contains(carried, addr.IPv4) {
			c.IPv4 = netip.Addr{}
		}
		if !slices.Contains(carried, addr.IPv6) {
			c.IPv6 = netip.Addr{}
		}
		if c.IPv4.IsValid() || c.IPv6.IsValid() {
			out = append(out, &c)
		}
	}
	return out
}

func tunnelPeer(p *Peer) tunnel.Peer {
	return tunnel.Peer{PodIP: p.PodIP, IPv4: p.IPv4, IPv6: p.IPv6}
}

// gatewayAddrs returns the gateway tunnel addresses of the families.
func (a *Agent) gatewayAddrs(fams []addr.Family) api.Addrs {
	var out api.Addrs
	for _, f := range fams {
		if f == addr.IPv6 {
			out.IPv6 = a.cfg.Addr.Gateway(f)
		} else {
			out.IPv4 = a.cfg.Addr.Gateway(f)
		}
	}
	return out
}

// reconcile runs one pass and sets the readiness from it: the gateway is ready
// while the last pass had no global failure and, in vpn mode, the exit serves a
// family. A global failure (the firewall, the routes, the tunnel setup, the pod
// list, the sockets) or a closed exit takes it out of the Service endpoints, since
// its clients are locked or would lose their traffic. An error that concerns one
// pod (its tunnel, the conntrack entries of an address) is logged and retried, but
// keeps the gateway ready: otherwise one pod that fails could take the tunnels of
// all others out of the Service. The returned error covers both kinds.
func (a *Agent) reconcile() error {
	a.exitServes = true
	soft, err := a.apply()
	switch {
	case err != nil:
		a.setReady(false, "the last reconcile failed: "+err.Error())
	case !a.exitServes:
		a.setReady(false, "the exit serves no family")
	default:
		a.setReady(true, "")
	}
	return errors.Join(err, errors.Join(soft...))
}

// apply makes the system equal to the pods and the exit. The order keeps
// traffic whole: a peer is added before the firewall admits it and the snapshot
// answers its hello, and removed after both stopped mentioning it. err holds the
// global failures, soft the ones of single pods.
func (a *Agent) apply() (soft []error, err error) {
	cfg := a.cfg
	link, err := a.deps.Pod.Info()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", nft.DefaultPodInterface, err)
	}
	own, ok := ownAddr(link.Addrs, cfg.OuterFamily)
	if !ok {
		return nil, fmt.Errorf("%s has no %s address", nft.DefaultPodInterface, cfg.OuterFamily)
	}
	st := a.deps.Exit.State()
	mtu, err := a.tunnelMTU(link.MTU, st)
	if err != nil {
		return nil, err
	}
	carried, avail := a.families(mtu, st)
	if len(carried) == 0 {
		return nil, errors.New("no tunnel family is left")
	}
	a.exitServes = cfg.Exit != config.ExitVPN || len(avail) > 0

	pods, err := a.watch.list()
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	table, problems := BuildTable(cfg.Addr, cfg.OuterFamily, pods)
	stale := stalePods(pods, a.digest)
	problems = append(problems, staleProblems(stale, cfg.Flags.EvictStale && a.deps.Digest != nil)...)

	var errs []error
	if err := a.deps.Router.ReconcileGateway(a.routeConfig()); err != nil {
		errs = append(errs, fmt.Errorf("routes: %w", err))
	}

	key := setupKey{mtu: mtu, families: fmt.Sprintf("%v", carried), own: own}
	force := a.setup == nil || *a.setup != key
	gw := a.gatewayAddrs(carried)
	if force {
		tcfg := cfg.Tunnel
		tcfg.Families = carried
		gc := tunnel.GatewayConfig{
			Config: tcfg,
			Self:   tunnel.Peer{PodIP: own, IPv4: gw.IPv4, IPv6: gw.IPv6},
			MTU:    mtu,
		}
		if slices.Contains(carried, addr.IPv4) {
			gc.TunnelIPv4 = cfg.Addr.TunnelIPv4
		}
		if slices.Contains(carried, addr.IPv6) {
			gc.TunnelIPv6 = cfg.Addr.TunnelIPv6
		}
		if err := a.deps.Tunnel.SetupGateway(gc); err != nil {
			return nil, errors.Join(append(errs, fmt.Errorf("set up the %s tunnel: %w", cfg.Flags.TunnelDriver, err))...)
		}
		a.setup = &key
		klog.InfoS("tunnel set up", "driver", cfg.Flags.TunnelDriver, "mtu", mtu, "families", fmt.Sprintf("%v", carried), "podIP", own)
	}

	wanted := trim(table.Peers, carried)
	have, err := a.deps.Tunnel.Peers()
	if err != nil {
		// Without the kernel state no peer is added or removed. The peers that exist
		// keep working and the firewall stays as it is.
		return nil, errors.Join(append(errs, fmt.Errorf("list tunnel peers: %w", err))...)
	}
	ready, changes, perr := a.syncPeers(wanted, have, force)
	soft = append(soft, perr...)

	if err := a.listen(own, carried); err != nil {
		errs = append(errs, err)
	}

	forwards, fp := buildForwards(ready, cfg.ForwardAllow, cfg.Exit == config.ExitVPN)
	traffic, tp := buildPeerTraffic(ready, cfg.PeerTraffic)
	problems = append(problems, fp...)
	problems = append(problems, tp...)
	spec, err := a.spec(carried, avail, table, ready, forwards, traffic)
	if err != nil {
		return soft, errors.Join(append(errs, err)...)
	}
	if err := a.deps.Firewall.Apply(spec); err != nil {
		return soft, errors.Join(append(errs, fmt.Errorf("nft: %w", err))...)
	}

	base := snapshot{
		instance: a.opts.InstanceID, version: cfg.Version, nonceKey: a.opts.NonceKey,
		driver: cfg.Flags.TunnelDriver, outer: cfg.OuterFamily,
		mtu: mtu, gateway: gw, avail: avail,
		dns: dnsAddrs(gw),
	}
	if base.driver == tunnel.VXLAN {
		base.vxlanID = uint32(cfg.Flags.VXLANID)
	}
	for _, p := range a.deps.Tunnel.Ports() {
		base.ports = append(base.ports, api.Port{Family: p.Family, Proto: p.Proto, Number: p.Number})
	}
	a.handler.snap.Store(newSnapshot(base, ready, table.Rejected))
	a.dir.set(ready)

	soft = append(soft, a.removePeers(changes)...)

	a.report(problems)
	return soft, errors.Join(errs...)
}

func dnsAddrs(gw api.Addrs) []netip.Addr {
	var out []netip.Addr
	for _, a := range []netip.Addr{gw.IPv4, gw.IPv6} {
		if a.IsValid() {
			out = append(out, a)
		}
	}
	return out
}

// peerChanges is what syncPeers leaves for after the firewall changed.
type peerChanges struct {
	// gone are the kernel peers no pod wants any more.
	gone []tunnel.Peer
	// flush are the tunnel addresses whose conntrack entries belong to a pod that is
	// not there any more.
	flush []netip.Addr
}

// syncPeers adds and updates the tunnel peers. It returns the peers that have a
// tunnel afterwards. force adds every wanted peer again, which updates what
// depends on the MTU. The unwanted peers are removed later, see removePeers.
func (a *Agent) syncPeers(wanted []*Peer, have []tunnel.Peer, force bool) (ready []*Peer, ch peerChanges, errs []error) {
	haveBy := make(map[netip.Addr]tunnel.Peer, len(have))
	for _, h := range have {
		haveBy[h.PodIP] = h
	}
	want := make(map[netip.Addr]bool, len(wanted))
	for _, p := range wanted {
		want[p.PodIP] = true
		tp := tunnelPeer(p)
		h, exists := haveBy[p.PodIP]
		if exists && h == tp && !force {
			ready = append(ready, p)
			continue
		}
		if exists && h != tp {
			// The tunnel addresses of the pod changed, so the old devices go first.
			if err := a.deps.Tunnel.RemovePeer(h); err != nil {
				errs = append(errs, fmt.Errorf("remove the old tunnel of %s: %w", klog.KObj(p.Pod), err))
				continue
			}
			for _, old := range []netip.Addr{h.IPv4, h.IPv6} {
				if old.IsValid() && old != tp.IPv4 && old != tp.IPv6 {
					ch.flush = append(ch.flush, old)
				}
			}
		}
		if err := a.deps.Tunnel.AddPeer(tp); err != nil {
			errs = append(errs, fmt.Errorf("add the tunnel of %s: %w", klog.KObj(p.Pod), err))
			continue
		}
		if !exists {
			klog.InfoS("peer added", "pod", klog.KObj(p.Pod), "podIP", p.PodIP, "ipv4", p.IPv4, "ipv6", p.IPv6)
		}
		ready = append(ready, p)
	}
	for _, h := range have {
		if !want[h.PodIP] {
			ch.gone = append(ch.gone, h)
		}
	}
	sort.Slice(ch.gone, func(i, j int) bool { return ch.gone[i].PodIP.Less(ch.gone[j].PodIP) })
	return ready, ch, errs
}

// removePeers removes the tunnels nobody wants and flushes the conntrack entries
// of their addresses, so a pod that gets such an address later starts clean.
func (a *Agent) removePeers(ch peerChanges) []error {
	var errs []error
	flush := ch.flush
	for _, h := range ch.gone {
		if err := a.deps.Tunnel.RemovePeer(h); err != nil {
			errs = append(errs, fmt.Errorf("remove the tunnel of %s: %w", h.PodIP, err))
			continue
		}
		klog.InfoS("peer removed", "podIP", h.PodIP, "ipv4", h.IPv4, "ipv6", h.IPv6)
		flush = append(flush, h.IPv4, h.IPv6)
	}
	for _, ip := range flush {
		if !ip.IsValid() {
			continue
		}
		n, err := a.deps.Router.FlushConntrack(ip)
		if err != nil {
			errs = append(errs, fmt.Errorf("flush the conntrack entries of %s: %w", ip, err))
			continue
		}
		klog.V(2).InfoS("conntrack flushed", "address", ip, "entries", n)
	}
	return errs
}

// listen opens the control and DNS sockets on the addresses the gateway has now.
// The tunnel addresses exist once SetupGateway ran. A failure is retried by the
// next reconcile.
func (a *Agent) listen(own netip.Addr, carried []addr.Family) error {
	if a.ctrl == nil {
		return nil
	}
	ctrl := []netip.AddrPort{netip.AddrPortFrom(own, api.ControlPort)}
	dnsAddrs := []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), DNSPort)}
	for _, f := range carried {
		g := a.cfg.Addr.Gateway(f)
		ctrl = append(ctrl, netip.AddrPortFrom(g, api.ControlPort))
		dnsAddrs = append(dnsAddrs, netip.AddrPortFrom(g, DNSPort))
	}
	var errs []error
	if err := a.ctrl.SetListen(ctrl); err != nil {
		errs = append(errs, err)
	}
	if err := a.dns.SetListeners(dnsAddrs); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// spec builds the nftables spec of the gateway.
func (a *Agent) spec(carried, avail []addr.Family, table *Table, peers []*Peer, forwards []nft.Forward, traffic nft.PeerTraffic) (nft.GatewaySpec, error) {
	cfg := a.cfg
	s := nft.GatewaySpec{
		Exit:          cfg.Exit,
		LocalCIDRs:    cfg.LocalCIDRs,
		Driver:        cfg.Flags.TunnelDriver,
		OuterFamily:   cfg.OuterFamily,
		TunnelPorts:   a.deps.Tunnel.Ports(),
		VXLANDevice:   a.deps.VXLANDevice,
		ControlPort:   api.ControlPort,
		HealthPort:    cfg.HealthPort,
		DNSPort:       DNSPort,
		PodIPs:        table.PodIPs,
		Forwards:      forwards,
		PeerTraffic:   traffic,
		IPv6Available: slices.Contains(avail, addr.IPv6),
		NAT:           cfg.NAT.Mode,
		SNATIPv4:      cfg.NAT.IPv4,
		SNATIPv6:      cfg.NAT.IPv6,
		MSSClamp:      true,
	}
	if cfg.Exit == config.ExitVPN {
		s.ExitInterface = cfg.VPNInterface
		s.VPNEndpoints = cfg.VPNEndpoints
		s.VPNPorts = cfg.VPNPorts
	}
	for _, f := range carried {
		s.TunnelPrefixes = append(s.TunnelPrefixes, cfg.Addr.Prefix(f))
		s.GatewayAddrs = append(s.GatewayAddrs, cfg.Addr.Gateway(f))
	}
	for _, p := range peers {
		np, err := peerDevices(a.namer, s.Driver, p)
		if err != nil {
			return s, err
		}
		s.Peers = append(s.Peers, np)
	}
	return s, nil
}

// report raises the findings about pods as events and log lines. A finding is
// reported once while it stays the same, and again if it returns after it was gone.
func (a *Agent) report(problems []Problem) {
	seen := make(map[problemKey]string, len(problems))
	for _, p := range problems {
		k := problemKey{pod: podKey(p.Pod), uid: string(p.Pod.UID), reason: p.Reason}
		seen[k] = p.Message
		if a.reported[k] == p.Message {
			continue
		}
		klog.InfoS("pod finding", "pod", klog.KObj(p.Pod), "reason", p.Reason, "message", p.Message)
		if a.deps.Events != nil {
			a.deps.Events.Event(p.Pod, corev1.EventTypeWarning, p.Reason, p.Message)
		}
	}
	a.reported = seen
}
