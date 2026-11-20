// SPDX-License-Identifier: GPL-3.0-only

// Package client is the client sidecar of a routed pod. It runs as the first init
// container with restartPolicy Always, so its startup probe holds back every later
// container until the tunnel works, and it keeps running as the keepalive.
//
// The start sequence fails closed at every step:
//
//  1. Leak lock (nftables). It is the first action, before the first DNS query, and
//     stays for the life of the pod netns. A restart replaces it with the
//     same rules and never removes it, a crash or SIGTERM leaves it in place.
//  2. Every default route goes, the cluster CIDRs get routes via the pod network.
//  3. The gateway name resolves at the kube-dns servers. The lock follows the
//     addresses.
//  4. Hello over eth0, then the tunnel devices, the lock for the tunnel ports and
//     devices and the default routes into the tunnel. A family the reply does
//     not carry gets no default route and stays dropped.
//  5. Echo per family over the tunnel, then the client marks itself ready.
//
// The keepalive echoes every interval. Missed echoes or an echo that shows a new
// gateway instance, parameter digest or family set make the client resolve and
// hello again and reconfigure. Lock and routes stay in place meanwhile, so an
// unreachable gateway blackholes the traffic of the pod and never leaks it.
package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/api"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// DefaultKeepaliveInterval is the time between echos in the sidecar phase.
const DefaultKeepaliveInterval = 10 * time.Second

// Echo timing: three sends one second apart, so a round takes three seconds at
// most and is shorter than the interval.
const (
	echoTimeout = time.Second
	echoRetries = 2
)

// Run runs the client until ctx ends. It returns nil on shutdown and an error for
// a failure that a retry cannot fix, such as a kernel without the tunnel driver.
// The kubelet then restarts the container, the leak lock stays.
func Run(ctx context.Context, cfg *config.ResolvedClient) error {
	h, err := newHost()
	if err != nil {
		return err
	}
	defer h.Close()
	return run(ctx, cfg, newDeps(h))
}

// deps are the seams of the start sequence.
type deps struct {
	host host
	// resolve returns the addresses of the name, asking the servers.
	resolve func(ctx context.Context, name string, servers []netip.Addr) ([]netip.Addr, error)
	// echo sends one echo to the gateway tunnel address gw from the tunnel
	// address self.
	echo func(ctx context.Context, gw, self netip.Addr, seq uint64, nonce, instanceID string) (*api.EchoReply, error)

	readyFile   string
	controlPort uint16
	interval    time.Duration
	// retryMin and retryMax bound the wait between attempts to reach the gateway.
	retryMin, retryMax time.Duration
	helloOpts          []control.Option
}

func newDeps(h host) deps {
	d := deps{
		host:        h,
		resolve:     resolver{}.lookup,
		readyFile:   ReadyFile,
		controlPort: api.ControlPort,
		interval:    DefaultKeepaliveInterval,
		retryMin:    500 * time.Millisecond,
		retryMax:    5 * time.Second,
	}
	d.echo = d.echoOverTunnel
	return d
}

func (d deps) echoOverTunnel(ctx context.Context, gw, self netip.Addr, seq uint64, nonce, instanceID string) (*api.EchoReply, error) {
	return control.Echo(ctx, netip.AddrPortFrom(gw, d.controlPort), seq,
		control.WithLocalAddr(self), control.WithNonce(nonce, instanceID), control.WithTimeout(echoTimeout), control.WithRetries(echoRetries))
}

// session is the tunnel one successful hello built.
type session struct {
	reply *api.HelloReply
	// gwTunnel and selfTunnel are the tunnel addresses per carried family.
	gwTunnel, selfTunnel map[addr.Family]netip.Addr
	families             []addr.Family
	// echoFamilies are the families the gateway reported available at the first
	// echo. A later difference makes the client hello again.
	echoFamilies []addr.Family
	// params describes the configuration, to log what a reconfigure changed.
	params params
}

// params is the configuration that one hello reply yields.
type params struct {
	GatewayPod netip.Addr
	Pod        netip.Addr
	Driver     string
	Outer      addr.Family
	Families   []addr.Family
	MTU        int
	Ports      []uint16
	VXLANID    uint32
	Self       [2]netip.Addr
	Gateway    [2]netip.Addr
}

type client struct {
	cfg *config.ResolvedClient
	d   deps

	cidrs []netip.Prefix
	// The lock follows these, every field only ever changes by a newer hello.
	gateways []netip.Addr
	ports    []uint16
	protos   []uint8
	devices  []string
	applied  *nft.ClientSpec

	current *session
	seq     uint64
	ready   bool
}

// fatalError marks a failure that a retry cannot fix.
type fatalError struct{ error }

func (e fatalError) Unwrap() error { return e.error }

// statusError is a hello answer other than ok.
type statusError struct {
	status  api.Status
	message string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("the gateway answers %s: %s", e.status, e.message)
}

func run(ctx context.Context, cfg *config.ResolvedClient, d deps) error {
	c := &client{cfg: cfg, d: d, cidrs: lockCIDRs(cfg)}
	if err := clearReady(d.readyFile); err != nil {
		return err
	}
	// The lock goes first: no DNS query, no route change before it.
	if err := c.applyLock(); err != nil {
		return fmt.Errorf("leak lock: %w", err)
	}
	if err := d.host.Confine(c.cidrs); err != nil {
		return fmt.Errorf("confine the pod network to the cluster CIDRs: %w", err)
	}
	klog.InfoS("leak lock in place", "gateway", cfg.Flags.GatewayName)
	for {
		s, err := c.establish(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil //nolint:nilerr // SIGTERM is a clean exit, the lock stays
			}
			return err
		}
		if !c.ready {
			if err := markReady(d.readyFile); err != nil {
				return err
			}
			c.ready = true
			klog.InfoS("tunnel up, ready", "driver", s.reply.Driver)
		}
		reason := c.keepalive(ctx, s)
		if ctx.Err() != nil {
			klog.InfoS("shutting down, the leak lock stays")
			return nil //nolint:nilerr // SIGTERM is a clean exit
		}
		klog.InfoS("building the tunnel again, lock and routes stay", "reason", reason)
	}
}

// lockCIDRs are the networks the lock opens on the pod interface and the routes
// follow: the local CIDRs and the kube-dns servers, which the client asks before
// any tunnel exists.
func lockCIDRs(cfg *config.ResolvedClient) []netip.Prefix {
	out := slices.Clone(cfg.LocalCIDRs)
	for _, a := range cfg.DNSKubernetes {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

// lockSpec renders the wanted lock from what the client knows now.
func (c *client) lockSpec() nft.ClientSpec {
	return nft.ClientSpec{
		GatewayIPs:      slices.Clone(c.gateways),
		ControlPort:     c.d.controlPort,
		TunnelPorts:     slices.Clone(c.ports),
		TunnelProtocols: slices.Clone(c.protos),
		ClusterCIDRs:    slices.Clone(c.cidrs),
		TunnelDevices:   slices.Clone(c.devices),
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

// establish runs resolve, hello, tunnel and first echo until they all work.
// Anything that can heal by itself (DNS, a gateway that is down or has not seen
// the pod yet, a lost echo) is retried with a growing wait. It returns an error
// only for a failure of the local setup or when ctx ends.
func (c *client) establish(ctx context.Context) (*session, error) {
	wait := c.d.retryMin
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s, err := c.attempt(ctx)
		if err == nil {
			return s, nil
		}
		var fatal fatalError
		if errors.As(err, &fatal) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		delay := wait
		var se *statusError
		switch {
		case errors.As(err, &se) && se.status == api.StatusUnknown:
			klog.V(2).InfoS("the gateway has not seen this pod yet, asking again", "in", delay)
		case errors.As(err, &se):
			// A collision or a stale client does not heal in seconds, but a gateway
			// that lets go of the address does, so keep asking at the slow pace.
			delay = c.d.retryMax
			klog.ErrorS(err, "the pod gets no tunnel and stays locked, asking again", "in", delay)
		default:
			klog.InfoS("the tunnel is not up yet, trying again", "err", err.Error(), "in", delay)
		}
		if err := sleep(ctx, delay); err != nil {
			return nil, err
		}
		wait = min(wait*2, c.d.retryMax)
	}
}

func (c *client) attempt(ctx context.Context) (*session, error) {
	gws, err := c.d.resolve(ctx, c.cfg.Flags.GatewayName, c.cfg.DNSKubernetes)
	if err != nil {
		return nil, fmt.Errorf("resolve the gateway %s: %w", c.cfg.Flags.GatewayName, err)
	}
	if !slices.Equal(gws, c.gateways) {
		klog.InfoS("gateway addresses", "gateway", c.cfg.Flags.GatewayName, "addresses", gws, "before", c.gateways)
		c.gateways = gws
		if err := c.applyLock(); err != nil {
			return nil, fatalError{fmt.Errorf("leak lock: %w", err)}
		}
	}
	reply, err := c.hello(ctx, gws)
	if err != nil {
		return nil, err
	}
	if reply.Status != api.StatusOK {
		return nil, &statusError{status: reply.Status, message: reply.Message}
	}
	s, err := c.configure(reply, gws)
	if err != nil {
		return nil, err
	}
	if err := c.verify(ctx, s); err != nil {
		return nil, err
	}
	return s, nil
}

// hello asks the gateway addresses in turn, so a gateway that answers on one
// family only still works.
func (c *client) hello(ctx context.Context, gws []netip.Addr) (*api.HelloReply, error) {
	var errs []error
	for _, gw := range gws {
		reply, err := control.Hello(ctx, netip.AddrPortFrom(gw, c.d.controlPort), c.cfg.Version, c.d.helloOpts...)
		if err == nil {
			return reply, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// configure builds the tunnel from the hello reply: the device, the lock for its
// ports and devices, and the default routes of the carried families.
func (c *client) configure(reply *api.HelloReply, gws []netip.Addr) (*session, error) {
	tcfg, err := tunnelConfig(reply)
	if err != nil {
		return nil, err
	}
	overhead, err := tunnel.OverheadOf(reply.Driver, reply.Outer)
	if err != nil {
		return nil, fmt.Errorf("the gateway announces a tunnel this client does not know: %w", err)
	}
	link, err := c.d.host.PodLink()
	if err != nil {
		return nil, fatalError{err}
	}
	self, ok := link.IPs[reply.Outer]
	if !ok {
		return nil, fmt.Errorf("the gateway wants %s outer packets, the pod has no %s address", reply.Outer, reply.Outer)
	}
	gwPod := firstOf(gws, reply.Outer)
	if !gwPod.IsValid() {
		return nil, fmt.Errorf("the gateway wants %s outer packets, %s has no %s address", reply.Outer, c.cfg.Flags.GatewayName, reply.Outer)
	}
	// The gateway sizes the tunnel for its own eth0, the nodes of the two pods
	// may differ.
	mtu := reply.MTU
	if link.MTU > 0 {
		mtu = min(mtu, link.MTU-overhead)
	}

	s := &session{
		reply:      reply,
		families:   slices.Clone(reply.Families),
		gwTunnel:   map[addr.Family]netip.Addr{},
		selfTunnel: map[addr.Family]netip.Addr{},
	}
	selfPeer, gwPeer := tunnel.Peer{PodIP: self}, tunnel.Peer{PodIP: gwPod}
	for _, f := range s.families {
		if f == addr.IPv6 {
			selfPeer.IPv6, gwPeer.IPv6 = reply.Pod.IPv6, reply.Gateway.IPv6
			s.selfTunnel[f], s.gwTunnel[f] = reply.Pod.IPv6, reply.Gateway.IPv6
		} else {
			selfPeer.IPv4, gwPeer.IPv4 = reply.Pod.IPv4, reply.Gateway.IPv4
			s.selfTunnel[f], s.gwTunnel[f] = reply.Pod.IPv4, reply.Gateway.IPv4
		}
	}
	// The lock opens the ports of the reply before the driver binds them, so the
	// first packet on a new tunnel port already meets the filter.
	c.ports = portNumbers(reply.Ports)
	c.protos = nil
	if reply.Driver == tunnel.IPIP {
		for _, f := range s.families {
			c.protos = append(c.protos, ipProtocol(f))
		}
	}
	if err := c.applyLock(); err != nil {
		return nil, fatalError{fmt.Errorf("leak lock: %w", err)}
	}
	devs, err := c.d.host.SetupTunnel(reply.Driver, tunnel.ClientConfig{Config: tcfg, Self: selfPeer, MTU: mtu}, gwPeer)
	if err != nil {
		return nil, fatalError{fmt.Errorf("tunnel driver %s: %w", reply.Driver, err)}
	}
	c.devices = nil

	var defs []route.TunnelDefault
	for _, f := range s.families {
		dev := devs[f]
		if dev == "" {
			return nil, fatalError{fmt.Errorf("tunnel driver %s built no device for %s", reply.Driver, f)}
		}
		if !slices.Contains(c.devices, dev) {
			c.devices = append(c.devices, dev)
		}
		def := route.TunnelDefault{Dev: dev, Family: f}
		if reply.Driver == tunnel.VXLAN {
			// The device holds a /32 and a /128 and no on-link prefix, so the next hop is
			// reachable only as on-link.
			def.Gw = s.gwTunnel[f]
		}
		defs = append(defs, def)
	}
	// The devices are known only now. The lock lets traffic from them pass.
	if err := c.applyLock(); err != nil {
		return nil, fatalError{fmt.Errorf("leak lock: %w", err)}
	}
	// A family the reply does not carry has no entry, so SetDefaults removes its
	// default route and its traffic ends at the lock.
	if err := c.d.host.SetDefaults(defs); err != nil {
		return nil, fatalError{fmt.Errorf("default routes: %w", err)}
	}

	s.params = params{
		GatewayPod: gwPod, Pod: self, Driver: reply.Driver, Outer: reply.Outer,
		Families: s.families, MTU: mtu, Ports: c.ports, VXLANID: tcfg.VXLANID,
		Self:    [2]netip.Addr{selfPeer.IPv4, selfPeer.IPv6},
		Gateway: [2]netip.Addr{gwPeer.IPv4, gwPeer.IPv6},
	}
	c.logConfigured(s)
	return s, nil
}

func (c *client) logConfigured(s *session) {
	switch {
	case c.current == nil:
		klog.InfoS("tunnel configured", "driver", s.params.Driver, "outer", s.params.Outer, "families", s.params.Families,
			"mtu", s.params.MTU, "pod", s.params.Self, "gateway", s.params.Gateway, "gatewayVersion", s.reply.GatewayVersion)
	case !reflect.DeepEqual(c.current.params, s.params):
		klog.InfoS("tunnel reconfigured", "driver", s.params.Driver, "outer", s.params.Outer, "families", s.params.Families,
			"mtu", s.params.MTU, "pod", s.params.Self, "gateway", s.params.Gateway, "before", c.current.params)
	default:
		klog.V(2).InfoS("tunnel unchanged")
	}
	c.current = s
}

// verify sends the first echo of a session and records what the gateway reports.
func (c *client) verify(ctx context.Context, s *session) error {
	replies, err := c.echoRound(ctx, s)
	if err != nil {
		return err
	}
	for _, r := range replies {
		if r.InstanceID != s.reply.InstanceID || r.ParamsDigest != s.reply.ParamsDigest {
			return errors.New("the gateway changed while the tunnel was built")
		}
	}
	s.echoFamilies = sortedFamilies(replies[0].Families)
	return nil
}

// echoRound echoes the gateway tunnel address of every carried family. It
// returns on the first family that gets no reply.
func (c *client) echoRound(ctx context.Context, s *session) ([]*api.EchoReply, error) {
	var out []*api.EchoReply
	for _, f := range s.families {
		c.seq++
		r, err := c.d.echo(ctx, s.gwTunnel[f], s.selfTunnel[f], c.seq, s.reply.Nonce, s.reply.InstanceID)
		if err != nil {
			return nil, fmt.Errorf("echo over the tunnel, %s: %w", f, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// keepalive echoes every interval and returns the reason to build the tunnel
// again, or when ctx ends.
func (c *client) keepalive(ctx context.Context, s *session) string {
	t := time.NewTicker(c.d.interval)
	defer t.Stop()
	misses := 0
	for {
		select {
		case <-ctx.Done():
			return "shutdown"
		case <-t.C:
		}
		replies, err := c.echoRound(ctx, s)
		if err != nil {
			if ctx.Err() != nil {
				return "shutdown"
			}
			misses++
			klog.InfoS("keepalive missed", "misses", misses, "limit", c.cfg.Flags.KeepaliveMisses, "err", err.Error())
			if misses >= c.cfg.Flags.KeepaliveMisses {
				return fmt.Sprintf("%d keepalives missed", misses)
			}
			continue
		}
		misses = 0
		for _, r := range replies {
			switch {
			case r.InstanceID != s.reply.InstanceID:
				return "the gateway agent restarted"
			case r.ParamsDigest != s.reply.ParamsDigest:
				return "the gateway parameters changed"
			case !slices.Equal(sortedFamilies(r.Families), s.echoFamilies):
				return fmt.Sprintf("the gateway families changed to %v", r.Families)
			}
		}
	}
}

// tunnelConfig derives the driver configuration from the hello reply.
func tunnelConfig(r *api.HelloReply) (tunnel.Config, error) {
	cfg := tunnel.Config{
		OuterFamily: r.Outer,
		Families:    slices.Clone(r.Families),
		VXLANID:     tunnel.DefaultVXLANID,
	}
	if r.VXLANID != 0 {
		cfg.VXLANID = r.VXLANID
	}
	has := map[addr.Family]bool{}
	for _, p := range r.Ports {
		switch r.Driver {
		case tunnel.FOU:
			if p.Family == addr.IPv6 {
				cfg.FOUPortIPv6, has[addr.IPv6] = p.Number, true
			} else {
				cfg.FOUPortIPv4, has[addr.IPv4] = p.Number, true
			}
		case tunnel.GUE:
			cfg.GUEPort, has[0] = p.Number, true
		case tunnel.VXLAN:
			cfg.VXLANPort, has[0] = p.Number, true
		}
	}
	switch r.Driver {
	case tunnel.FOU:
		for _, f := range r.Families {
			if !has[f] {
				return cfg, fmt.Errorf("the gateway announces tunnel driver fou without a port for %s", f)
			}
		}
	case tunnel.GUE, tunnel.VXLAN:
		if !has[0] {
			return cfg, fmt.Errorf("the gateway announces tunnel driver %s without a port", r.Driver)
		}
	}
	return cfg, nil
}

func portNumbers(ps []api.Port) []uint16 {
	var out []uint16
	for _, p := range ps {
		if !slices.Contains(out, p.Number) {
			out = append(out, p.Number)
		}
	}
	return out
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

func sortedFamilies(fs []addr.Family) []addr.Family {
	out := slices.Clone(fs)
	slices.Sort(out)
	return out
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
