// SPDX-License-Identifier: GPL-3.0-only

// Package client is the client sidecar of a routed pod. It runs as the first init
// container with restartPolicy Always, so its startup probe holds back every later
// container until the tunnel works, and it keeps running as the poller of the
// gateway address.
//
// Everything static of the tunnel comes from the arguments the controller put on
// the container: the driver, the ports, the VNI, the fixed gateway tunnel
// addresses, the cluster IPs of the gateway Service. The client derives its own
// tunnel addresses from its pod IP with the function the gateway uses. The one
// dynamic value is the pod IP of the gateway, which the gateway serves on the
// cluster IPs (see package control).
//
// The start sequence leaves the pod without a way out if any step fails:
//
//  1. Leak lock (nftables). It is the first action and stays for the life of the
//     pod netns. Its tunnel ports and protocols come from the flags and stay in
//     every state, so foreign tunnel packets are dropped even before the first poll. A restart replaces it with the same rules and never removes it, a
//     crash or SIGTERM leaves it in place.
//  2. Every default route goes. The local CIDRs, the cluster IPs of the gateway
//     Service and the gateway pod IP get routes via the pod network. The last one
//     keeps the tunnel packets working while the local CIDRs are empty. Connections
//     that arrive on the pod interface are answered over it, whoever started them
//     (kubelet probes, Services, Ingress), see route.Router.ConfineClient.
//  3. The gateway config is read from the cluster IPs until one answers. The lock
//     follows the gateway pod IP, then the tunnel devices, the lock for the tunnel
//     ports and devices and the default routes into the tunnel come up.
//  4. A DNS query to the gateway tunnel address, sent through the tunnel, must be
//     answered. The gateway answers only for a peer it has, so the answer proves
//     the other end of the tunnel exists. A gateway pod that has not seen this pod
//     yet, or a pod that lost a tunnel address collision, gets no answer.
//  5. The client marks itself ready.
//
// The poll repeats every interval. A new gateway pod IP retargets the tunnel and the
// lock, and the conntrack entries of the old gateway pod go. A failed poll keeps the
// state as it is: lock and routes stay in place, so a gateway that is gone
// blackholes the traffic of the pod and never leaks it. When no poll has succeeded
// for -tunnel-timeout the client closes the tunnel: the default routes are gone and
// the gateway set of the lock is empty, so the pod stays cut off until a poll
// succeeds again. An answer is a failed poll when its wireDigest differs from the
// one the sidecar was rendered for, or when its gateway IP of the outer family is a
// loopback or link-local address. The release and the image are not part of the wireDigest,
// so a sidecar of an older release keeps its tunnel until the controller replaces it.
package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/miekg/dns"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// DefaultPollInterval is the time between two reads of the gateway config.
const DefaultPollInterval = config.ClientPollInterval

// proveTimeout bounds one DNS query through the tunnel.
const proveTimeout = 2 * time.Second

// Run runs the client until ctx ends. It returns nil on shutdown and an error for
// a failure that a retry cannot fix, such as a kernel without the tunnel driver.
// The kubelet then restarts the container, the leak lock stays.
func Run(ctx context.Context, cfg *config.ResolvedClient) error {
	h, err := newHost()
	if err != nil {
		return err
	}
	defer h.Close()
	d := newDeps(h)
	d.timeout = cfg.Flags.TunnelTimeout
	return run(ctx, cfg, d)
}

// deps are the seams of the start sequence.
type deps struct {
	host host
	// fetch reads the gateway config from one cluster IP.
	fetch func(ctx context.Context, clusterIP netip.Addr) (control.Config, error)
	// answers sends a DNS query to the gateway tunnel address gw, port 53, and
	// returns nil when anything answers.
	answers func(ctx context.Context, gw netip.Addr) error

	// timeout is the time without a successful poll that closes the tunnel.
	timeout time.Duration

	readyFile string
	interval  time.Duration
	// retryMin and retryMax bound the wait between attempts to reach the gateway.
	retryMin, retryMax time.Duration
}

func newDeps(h host) deps {
	return deps{
		host: h,
		fetch: func(ctx context.Context, ip netip.Addr) (control.Config, error) {
			return control.Fetch(ctx, control.HostPort(ip))
		},
		answers:   dnsAnswers,
		readyFile: ReadyFile,
		interval:  DefaultPollInterval,
		retryMin:  500 * time.Millisecond,
		retryMax:  5 * time.Second,
	}
}

// fatalError marks a failure that a retry cannot fix.
type fatalError struct{ error }

func (e fatalError) Unwrap() error { return e.error }

// session is the tunnel one gateway config built.
type session struct {
	gatewayIPs []netip.Addr
	params     params
}

// params describes the configuration, to log what a retarget changed.
type params struct {
	GatewayPod netip.Addr
	Pod        netip.Addr
	Driver     string
	Outer      addr.Family
	Families   []addr.Family
	MTU        int
	Ports      []uint16
	Self       [2]netip.Addr
	Gateway    [2]netip.Addr
}

type client struct {
	cfg *config.ResolvedClient
	d   deps

	// cidrs are the networks the lock opens on the pod interface.
	cidrs []netip.Prefix
	// routed are the networks of the routes applied via the pod network gateway.
	routed []netip.Prefix
	// The lock follows these. ports and protos are fixed at start from the flags, so
	// the input chain of the lock drops foreign tunnel packets in every state.
	gateways []netip.Addr
	ports    []uint16
	protos   []uint8
	devices  []string
	// indexes holds the interface index of each of devices as built.
	indexes map[string]int
	applied *nft.ClientSpec

	current *session
	// proven is set when the gateway of current answered through the tunnel.
	proven bool
	// lastOK is the time of the last successful poll.
	lastOK time.Time
	// pollFailing and proveFailing are set while the failure of the poll, or of the proof
	// through the tunnel, is already logged, so a failure repeated every poll stays
	// out of the default verbosity.
	pollFailing, proveFailing bool
}

func run(ctx context.Context, cfg *config.ResolvedClient, d deps) error {
	c := &client{cfg: cfg, d: d, cidrs: lockCIDRs(cfg)}
	c.ports, c.protos = tunnelFilter(cfg)
	if err := clearReady(d.readyFile); err != nil {
		return err
	}
	// The lock goes first: no route change and no packet to the gateway before it.
	if err := c.applyLock(); err != nil {
		return fmt.Errorf("leak lock: %w", err)
	}
	if err := c.applyRoutes(); err != nil {
		return fmt.Errorf("confine the pod network to the cluster CIDRs: %w", err)
	}
	klog.InfoS("leak lock in place", "gatewayIPs", cfg.GatewayIPs)

	if err := c.establish(ctx); err != nil {
		if ctx.Err() != nil {
			return nil //nolint:nilerr // SIGTERM is a clean exit, the lock stays
		}
		return err
	}
	if err := markReady(d.readyFile); err != nil {
		return err
	}
	c.lastOK = time.Now()
	klog.InfoS("tunnel up, ready", "driver", cfg.Flags.TunnelDriver)

	t := time.NewTicker(d.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			klog.InfoS("shutting down, the leak lock stays")
			return nil
		case <-t.C:
		}
		if err := c.tick(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// tick is one poll of the steady state. It returns an error only for a failure of
// the local setup.
func (c *client) tick(ctx context.Context) error {
	err := c.refresh(ctx)
	var fatal fatalError
	if errors.As(err, &fatal) {
		return err
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil //nolint:nilerr // shutdown, not a failed poll
		}
		silent := time.Since(c.lastOK)
		v := logLevel(!c.pollFailing)
		c.pollFailing = true
		if c.current == nil {
			v.InfoS("the tunnel is closed, the gateway config is not refreshed", "err", err.Error(), "since", silent.Round(time.Second))
			return nil
		}
		v.InfoS("the gateway config is not refreshed, the tunnel stays as it is", "err", err.Error(), "since", silent.Round(time.Second), "closeAfter", c.d.timeout)
		if silent >= c.d.timeout {
			return c.closeTunnel()
		}
		return nil
	}
	if c.pollFailing {
		c.pollFailing = false
		klog.InfoS("the gateway config is refreshed again", "after", time.Since(c.lastOK).Round(time.Second))
	}
	c.lastOK = time.Now()
	if c.proven {
		return nil
	}
	if err := c.prove(ctx); err != nil {
		logLevel(!c.proveFailing).InfoS("the gateway does not answer through the tunnel yet", "err", err.Error())
		c.proveFailing = true
		return nil
	}
	c.proveFailing = false
	klog.InfoS("the gateway answers through the tunnel, ready")
	return markReady(c.d.readyFile)
}

// lockCIDRs are the networks the lock opens on the pod interface and the routes
// follow: the local CIDRs and the cluster IPs of the gateway Service, which the
// client asks before any tunnel exists.
func lockCIDRs(cfg *config.ResolvedClient) []netip.Prefix {
	out := slices.Clone(cfg.LocalCIDRs)
	for _, a := range cfg.GatewayIPs {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

// routeCIDRs are the networks routed via the pod network gateway. They are the lock
// CIDRs and the gateway pod IPs, which carry the tunnel packets and which the lock
// opens only for the tunnel ports.
func (c *client) routeCIDRs() []netip.Prefix {
	out := slices.Clone(c.cidrs)
	for _, a := range c.gateways {
		if p := netip.PrefixFrom(a, a.BitLen()); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// applyRoutes confines the pod network to routeCIDRs when they differ from the ones
// applied.
func (c *client) applyRoutes() error {
	want := c.routeCIDRs()
	if c.routed != nil && slices.Equal(c.routed, want) {
		return nil
	}
	if err := c.d.host.Confine(want); err != nil {
		return err
	}
	c.routed = want
	return nil
}

// lockSpec renders the wanted lock from what the client knows now.
func (c *client) lockSpec() nft.ClientSpec {
	return nft.ClientSpec{
		GatewayIPs:      slices.Clone(c.gateways),
		TunnelPorts:     slices.Clone(c.ports),
		TunnelProtocols: slices.Clone(c.protos),
		ClusterCIDRs:    slices.Clone(c.cidrs),
		TunnelDevices:   slices.Clone(c.devices),
		ReplyMark:       nft.ReplyMark,
	}
}

// applyLock replaces the lock when its spec differs from the one applied.
func (c *client) applyLock() error {
	spec := c.lockSpec()
	if c.applied != nil && reflect.DeepEqual(*c.applied, spec) {
		return nil
	}
	if err := c.d.host.ApplyLock(spec); err != nil {
		return err
	}
	c.applied = &spec
	return nil
}

// establish reads the gateway config and builds the tunnel until both work.
// Anything that can heal by itself (a gateway that is down or not ready) is retried
// with a growing wait. It returns an error only for a failure of the local setup or
// when ctx ends.
func (c *client) establish(ctx context.Context) error {
	wait := c.d.retryMin
	for {
		err := c.refresh(ctx)
		if err == nil {
			err = c.prove(ctx)
		}
		if err == nil {
			return nil
		}
		var fatal fatalError
		if errors.As(err, &fatal) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		klog.InfoS("the tunnel is not up yet, trying again", "err", err.Error(), "in", wait)
		if err := sleep(ctx, wait); err != nil {
			return err
		}
		wait = min(wait*2, c.d.retryMax)
	}
}

// checkTunnel returns an error once a device of the current tunnel is gone or
// replaced by another one of its name. The default route through it went with it,
// and nothing else brings the two back. A check that fails otherwise says nothing
// about the device, so the next one decides.
func (c *client) checkTunnel() error {
	if c.current == nil {
		return nil
	}
	for _, dev := range c.devices {
		index, err := c.d.host.LinkIndex(dev)
		switch {
		case errors.Is(err, errLinkGone):
			return fatalError{fmt.Errorf("the tunnel device %s is lost, exiting so that the restart builds it again", dev)}
		case err != nil:
			klog.ErrorS(err, "cannot check the tunnel device, trying again", "device", dev)
		case index != c.indexes[dev]:
			return fatalError{fmt.Errorf("the tunnel device %s is replaced, exiting so that the restart builds it again", dev)}
		}
	}
	return nil
}

// refresh reads the gateway config and builds the tunnel if the gateway pod IPs
// differ from the ones of the current session.
func (c *client) refresh(ctx context.Context) error {
	if err := c.checkTunnel(); err != nil {
		return err
	}
	gc, err := c.poll(ctx)
	if err != nil {
		return err
	}
	if c.current != nil && slices.Equal(c.current.gatewayIPs, gc.GatewayIPs) {
		klog.V(4).InfoS("gateway unchanged", "wireDigest", gc.WireDigest)
		return nil
	}
	s, err := c.configure(gc)
	if err != nil {
		return err
	}
	c.log(s, gc)
	old := c.current
	c.current, c.proven, c.proveFailing = s, false, false
	if old != nil {
		c.flushGateways(old.gatewayIPs, s.gatewayIPs)
	}
	return nil
}

// flushGateways drops the conntrack entries towards and from the gateway pod IPs
// of before that the tunnel no longer targets, so no established flow outlives the
// target and a pod that reuses the address starts clean. A failure is logged: the
// lock already follows the new gateway.
func (c *client) flushGateways(before, after []netip.Addr) {
	for _, ip := range before {
		if slices.Contains(after, ip) {
			continue
		}
		if err := c.d.host.FlushConntrack(ip); err != nil {
			klog.InfoS("conntrack of the old gateway is not flushed", "gatewayPod", ip, "err", err.Error())
		}
	}
}

// closeTunnel leaves the pod without a way out. The close holds because the default routes are gone and
// the tunnel addresses are host routes (/32 and /128), so nothing routes into the
// tunnel devices. An empty @gateways set is defence in depth: the lock names no
// gateway pod. The ready mark is removed, which turns the readiness probe
// unready. The tunnel devices stay, so the next successful poll rebuilds the rest
// through the idempotent setup. The tunnel exists again as soon as current is set,
// whether or not it is proven, so a later failed poll closes it again.
func (c *client) closeTunnel() error {
	old := c.current
	c.gateways = nil
	if err := c.applyLock(); err != nil {
		return fmt.Errorf("leak lock: %w", err)
	}
	if err := c.d.host.SetDefaults(nil); err != nil {
		return fmt.Errorf("remove the default routes: %w", err)
	}
	if err := clearReady(c.d.readyFile); err != nil {
		return err
	}
	if old != nil {
		c.flushGateways(old.gatewayIPs, nil)
	}
	c.current, c.proven = nil, false
	klog.InfoS("the tunnel is closed after the timeout, the pod is cut off until the gateway answers", "timeout", c.d.timeout)
	return nil
}

// prove asks the gateway tunnel address of every carried family through the tunnel
// until one answers. Only an answer shows that the gateway has this pod as a peer.
func (c *client) prove(ctx context.Context) error {
	if c.current == nil {
		return errors.New("no tunnel")
	}
	var errs []error
	for _, gw := range c.current.params.Gateway {
		if !gw.IsValid() {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, proveTimeout)
		err := c.d.answers(pctx, gw)
		cancel()
		if err == nil {
			c.proven = true
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		errs = append(errs, fmt.Errorf("%s: %w", gw, err))
	}
	return fmt.Errorf("no DNS answer through the tunnel: %w", errors.Join(errs...))
}

// poll asks the cluster IPs in turn, so a Service that answers on one family only
// still works.
func (c *client) poll(ctx context.Context) (control.Config, error) {
	var errs []error
	for _, ip := range c.cfg.GatewayIPs {
		gc, err := c.d.fetch(ctx, ip)
		if err == nil {
			if gc, err = c.check(gc); err == nil {
				return gc, nil
			}
		}
		if ctx.Err() != nil {
			return control.Config{}, ctx.Err()
		}
		errs = append(errs, fmt.Errorf("%s: %w", ip, err))
	}
	return control.Config{}, errors.Join(errs...)
}

// check refuses an answer from a gateway of another wire format, and one whose
// gateway IP of the outer family lies outside the pod CIDR of that family or is a
// special address. The poll is unauthenticated and the lock opens for this IP, so
// anyone who answers the poll must not be able to name an address outside the pod
// network. It keeps only that IP: the other family is never used.
func (c *client) check(gc control.Config) (control.Config, error) {
	if gc.WireDigest != c.cfg.Flags.WireDigest {
		return gc, fmt.Errorf("the gateway runs wireDigest %s, this sidecar was rendered for %s", gc.WireDigest, c.cfg.Flags.WireDigest)
	}
	if err := gc.Validate(); err != nil {
		return gc, err
	}
	outer := c.cfg.OuterFamily
	ip := firstOf(gc.GatewayIPs, outer)
	if !ip.IsValid() {
		return gc, fmt.Errorf("the tunnel wants %s outer packets, the gateway has no %s address (it has %v)", outer, outer, gc.GatewayIPs)
	}
	if err := checkGatewayIP(ip, c.cfg.PodCIDRIPv4, c.cfg.PodCIDRIPv6); err != nil {
		return gc, err
	}
	gc.GatewayIPs = []netip.Addr{ip}
	return gc, nil
}

// checkGatewayIP accepts ip only inside the pod CIDR of its family, and never an
// address that cannot be a pod: unspecified, multicast, broadcast, loopback or
// link-local.
func checkGatewayIP(ip netip.Addr, pod4, pod6 netip.Prefix) error {
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fmt.Errorf("the gateway IP %s is an unspecified, multicast, broadcast, loopback or link-local address", ip)
	}
	pod := pod4
	if ip.Is6() {
		pod = pod6
	}
	if !pod.IsValid() || !pod.Contains(ip) {
		return fmt.Errorf("the gateway IP %s is outside the pod CIDR %s", ip, pod)
	}
	return nil
}

// configure builds the tunnel towards the gateway pod of gc: the device, the lock
// for its ports and devices, and the default routes of the carried families.
func (c *client) configure(gc control.Config) (*session, error) {
	cfg := c.cfg
	outer := cfg.OuterFamily
	overhead, err := tunnel.OverheadOf(cfg.Flags.TunnelDriver, outer)
	if err != nil {
		return nil, fatalError{err}
	}
	link, err := c.d.host.PodLink()
	if err != nil {
		return nil, fatalError{err}
	}
	self, ok := link.IPs[outer]
	if !ok {
		return nil, fatalError{fmt.Errorf("the tunnel wants %s outer packets, the pod has no %s address", outer, outer)}
	}
	gwPod := gc.GatewayIPs[0]
	mtu := cfg.Flags.TunnelMTU
	if link.MTU > 0 {
		if mtu == 0 {
			mtu = link.MTU - overhead
		} else {
			mtu = min(mtu, link.MTU-overhead)
		}
	}
	if mtu < 576 {
		return nil, fatalError{fmt.Errorf("the tunnel MTU %d (device MTU %d, overhead %d) is below 576", mtu, link.MTU, overhead)}
	}

	s := &session{gatewayIPs: slices.Clone(gc.GatewayIPs)}
	selfTunnel := map[addr.Family]netip.Addr{}
	gwTunnel := map[addr.Family]netip.Addr{}
	var fams []addr.Family
	selfPeer, gwPeer := tunnel.Peer{PodIP: self}, tunnel.Peer{PodIP: gwPod}
	for _, f := range cfg.Families {
		if f == addr.IPv6 && mtu < tunnel.MinIPv6MTU {
			klog.InfoS("IPv6 stays out of the tunnel, its MTU is too small", "mtu", mtu)
			continue
		}
		a, err := cfg.Addr.PodTunnel(self, f, cfg.Static[f])
		if err != nil {
			return nil, fatalError{fmt.Errorf("no %s tunnel address: %w", f, err)}
		}
		if !a.IsValid() {
			continue
		}
		fams = append(fams, f)
		selfTunnel[f], gwTunnel[f] = a, cfg.Addr.Gateway(f)
		if f == addr.IPv6 {
			selfPeer.IPv6, gwPeer.IPv6 = a, gwTunnel[f]
		} else {
			selfPeer.IPv4, gwPeer.IPv4 = a, gwTunnel[f]
		}
	}
	if len(fams) == 0 {
		return nil, fatalError{errors.New("the pod has no tunnel address in any family")}
	}

	tcfg := cfg.Tunnel
	tcfg.Families = fams
	// The lock follows the gateway pod IP and opens the ports before the driver
	// binds them, so the first packet on a new tunnel port already meets the filter.
	c.gateways = slices.Clone(gc.GatewayIPs)
	if err := c.applyLock(); err != nil {
		return nil, fatalError{fmt.Errorf("leak lock: %w", err)}
	}
	if err := c.applyRoutes(); err != nil {
		return nil, fatalError{fmt.Errorf("route to the gateway pod: %w", err)}
	}
	devs, err := c.d.host.SetupTunnel(cfg.Flags.TunnelDriver, tunnel.ClientConfig{Config: tcfg, Self: selfPeer, MTU: mtu}, gwPeer)
	if err != nil {
		return nil, fatalError{fmt.Errorf("tunnel driver %s: %w", cfg.Flags.TunnelDriver, err)}
	}
	c.devices, c.indexes = nil, map[string]int{}

	var defs []route.TunnelDefault
	for _, f := range fams {
		dev := devs[f]
		if dev == "" {
			return nil, fatalError{fmt.Errorf("tunnel driver %s built no device for %s", cfg.Flags.TunnelDriver, f)}
		}
		if !slices.Contains(c.devices, dev) {
			c.devices = append(c.devices, dev)
			index, err := c.d.host.LinkIndex(dev)
			if err != nil {
				return nil, fatalError{fmt.Errorf("the tunnel device %s: %w", dev, err)}
			}
			c.indexes[dev] = index
		}
		def := route.TunnelDefault{Dev: dev, Family: f}
		if cfg.Flags.TunnelDriver == tunnel.VXLAN {
			// The device holds a /32 and a /128 and no on-link prefix, so the next hop is
			// reachable only as on-link.
			def.Gw = gwTunnel[f]
		}
		defs = append(defs, def)
	}
	// The devices are known only now. The lock lets traffic from them pass.
	if err := c.applyLock(); err != nil {
		return nil, fatalError{fmt.Errorf("leak lock: %w", err)}
	}
	// A family without a tunnel has no entry, so SetDefaults removes its default
	// route and its traffic ends at the lock.
	if err := c.d.host.SetDefaults(defs); err != nil {
		return nil, fatalError{fmt.Errorf("default routes: %w", err)}
	}

	s.params = params{
		GatewayPod: gwPod, Pod: self, Driver: cfg.Flags.TunnelDriver, Outer: outer,
		Families: fams, MTU: mtu, Ports: c.ports,
		Self:    [2]netip.Addr{selfPeer.IPv4, selfPeer.IPv6},
		Gateway: [2]netip.Addr{gwPeer.IPv4, gwPeer.IPv6},
	}
	return s, nil
}

// logLevel is the verbosity of a line that is logged on the first occurrence and
// quieter on its repetitions.
func logLevel(first bool) klog.Verbose {
	if first {
		return klog.V(0)
	}
	return klog.V(2)
}

func (c *client) log(s *session, gc control.Config) {
	if c.current == nil {
		klog.InfoS("tunnel configured", "driver", s.params.Driver, "outer", s.params.Outer, "families", s.params.Families,
			"mtu", s.params.MTU, "pod", s.params.Self, "gateway", s.params.Gateway, "gatewayPod", s.params.GatewayPod, "wireDigest", gc.WireDigest, "configDigest", gc.ConfigDigest)
		return
	}
	klog.InfoS("tunnel retargeted", "gatewayPod", s.params.GatewayPod, "before", c.current.params.GatewayPod, "configDigest", gc.ConfigDigest)
}

// tunnelFilter returns the UDP ports and IP protocols the tunnel driver uses for
// the active families of the pod. The flags decide them, so they are known before
// the first poll.
func tunnelFilter(cfg *config.ResolvedClient) (ports []uint16, protos []uint8) {
	tcfg := cfg.Tunnel
	tcfg.Families = cfg.Families
	for _, p := range tunnel.PortsFor(cfg.Flags.TunnelDriver, tcfg) {
		if !slices.Contains(ports, p.Number) {
			ports = append(ports, p.Number)
		}
	}
	if cfg.Flags.TunnelDriver == tunnel.IPIP {
		for _, f := range cfg.Families {
			protos = append(protos, ipProtocol(f))
		}
	}
	return ports, protos
}

// ipProtocol is the IP protocol number of an inner family in ipip: 4 for IPv4 in
// IP, 41 for IPv6 in IP.
func ipProtocol(f addr.Family) uint8 {
	if f == addr.IPv6 {
		return 41
	}
	return 4
}

func firstOf(as []netip.Addr, f addr.Family) netip.Addr {
	for _, a := range as {
		if addr.FamilyOf(a) == f {
			return a
		}
	}
	return netip.Addr{}
}

// dnsAnswers asks port 53 of gw for the PTR of gw itself. The gateway DNS answers
// the reverse names of its tunnel addresses without an upstream, so the proof does
// not depend on the exit.
func dnsAnswers(ctx context.Context, gw netip.Addr) error {
	return dnsPTR(ctx, net.JoinHostPort(gw.String(), "53"), gw)
}

// dnsPTR sends the PTR query for a to server over UDP and returns nil for an
// answer with the code NOERROR.
func dnsPTR(ctx context.Context, server string, a netip.Addr) error {
	name, err := dns.ReverseAddr(a.String())
	if err != nil {
		return err
	}
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypePTR)
	cl := &dns.Client{Net: "udp", Timeout: proveTimeout}
	r, _, err := cl.ExchangeContext(ctx, m, server)
	if err != nil {
		return err
	}
	if r.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("the DNS answer is %s", dns.RcodeToString[r.Rcode])
	}
	return nil
}

// sleep waits for d or for ctx.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
