// SPDX-License-Identifier: GPL-3.0-only

// Package config defines the flags of the podexit subcommands as typed structs. A
// struct registers its flags on a flag.FlagSet and checks them with Validate or
// Resolve, which report every structural error that needs no kernel at once.
// Environment variables are applied by the caller (see cmd/podexit/env.go).
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// minMTU is the lowest -tunnel-mtu.
const minMTU = 576

// ClientPollInterval is the time between two reads of the gateway config by the
// client. -tunnel-timeout must span at least two of them.
const ClientPollInterval = 10 * time.Second

// DefaultTunnelTimeout is the default of -tunnel-timeout.
const DefaultTunnelTimeout = 30 * time.Second

// ClientArgs are the flags that fix the tunnel: the client takes them, and the
// gateway and the controller take the same ones. The controller renders them into
// the sidecar arguments, and the three of them derive addresses and ports from the
// same values.
type ClientArgs struct {
	Addressing
	// PodCIDRIPv6 is the cluster pod CIDR of IPv6. The client takes the gateway pod IP
	// of an IPv6 outer tunnel only from inside it, and the controller and the gateway
	// keep the tunnel prefixes and the routes of the gateway over eth0 apart from it.
	// Required with an IPv6 outer tunnel, optional otherwise.
	PodCIDRIPv6 string
	// LocalCIDRs are the networks the client keeps routes and lock holes for, so
	// the pod reaches them over the pod interface. Empty leaves only what the pod
	// needs itself: the gateway.
	LocalCIDRs List

	TunnelDriver      string
	TunnelOuterFamily string
	FOUPortIPv4       int
	FOUPortIPv6       int
	GUEPort           int
	VXLANID           int
	VXLANPort         int
	// TunnelMTU caps the tunnel MTU. 0 takes the pod interface MTU minus the driver
	// overhead.
	TunnelMTU int
	// TunnelTimeout is the time without a successful poll after which the client
	// closes the tunnel and cuts the pod off until the gateway answers again.
	TunnelTimeout time.Duration
}

// Register adds the flags to fs, with the defaults as values.
func (c *ClientArgs) Register(fs *flag.FlagSet) {
	c.Addressing.Register(fs)
	fs.StringVar(&c.PodCIDRIPv6, "pod-cidr-ipv6", "", "cluster pod CIDR of IPv6, required while -tunnel-outer-family is ipv6")
	fs.Var(&c.LocalCIDRs, "local-cidrs", "comma separated CIDRs that stay on the pod network and never enter the VPN, none if empty")
	fs.StringVar(&c.TunnelDriver, "tunnel-driver", tunnel.FOU, "tunnel driver: "+strings.Join(tunnel.Names(), ", "))
	fs.StringVar(&c.TunnelOuterFamily, "tunnel-outer-family", "ipv4", "family of the outer packets, the pod IP family: ipv4 or ipv6")
	fs.IntVar(&c.FOUPortIPv4, "fou-port-ipv4", tunnel.DefaultFOUPortIPv4, "UDP port of the fou driver for inner IPv4")
	fs.IntVar(&c.FOUPortIPv6, "fou-port-ipv6", tunnel.DefaultFOUPortIPv6, "UDP port of the fou driver for inner IPv6")
	fs.IntVar(&c.GUEPort, "gue-port", tunnel.DefaultGUEPort, "UDP port of the gue driver for both families")
	fs.IntVar(&c.VXLANID, "vxlan-id", tunnel.DefaultVXLANID, "VNI of the vxlan driver")
	fs.IntVar(&c.VXLANPort, "vxlan-port", tunnel.DefaultVXLANPort, "UDP port of the vxlan driver")
	fs.IntVar(&c.TunnelMTU, "tunnel-mtu", 0, "cap of the tunnel MTU, the pod interface MTU minus the driver overhead if 0")
	fs.DurationVar(&c.TunnelTimeout, "tunnel-timeout", DefaultTunnelTimeout, "time without a successful poll of the gateway config after which the client closes the tunnel, at least two poll intervals")
}

// WireVersion is the version of the wire format between client and gateway: the
// tunnel framing and the /v1/config answer. It is bumped by hand with every change
// of either, so a client and a gateway of different formats refuse each other.
const WireVersion = 1

// WireDigest identifies what a client and a gateway must agree on to exchange
// traffic: the tunnel driver, its ports and VNI, the outer family, the tunnel
// addressing, the MTU cap and WireVersion. Release, image and the other flags are
// not part of it, so a sidecar of an older release keeps its tunnel while the
// controller replaces it.
func (c ClientArgs) WireDigest() string {
	h := sha256.New()
	for _, f := range []string{
		"wire:" + strconv.Itoa(WireVersion),
		"driver:" + c.TunnelDriver,
		"outer:" + c.TunnelOuterFamily,
		"fou4:" + strconv.Itoa(c.FOUPortIPv4),
		"fou6:" + strconv.Itoa(c.FOUPortIPv6),
		"gue:" + strconv.Itoa(c.GUEPort),
		"vni:" + strconv.Itoa(c.VXLANID),
		"vxport:" + strconv.Itoa(c.VXLANPort),
		"mtu:" + strconv.Itoa(c.TunnelMTU),
		"podcidr4:" + c.PodCIDRIPv4,
		"tunnel4:" + c.TunnelIPv4,
		"tunnel6:" + c.TunnelIPv6,
	} {
		fmt.Fprintf(h, "%d:%s\n", len(f), f)
	}
	return hex.EncodeToString(h.Sum(nil))[:configDigestLength]
}

// Args renders the flags as the arguments the controller puts on the client
// container, in a fixed order.
func (c ClientArgs) Args() []string {
	return []string{
		"-pod-cidr-ipv4=" + c.PodCIDRIPv4,
		"-pod-cidr-ipv6=" + c.PodCIDRIPv6,
		"-tunnel-ipv4=" + c.TunnelIPv4,
		"-tunnel-ipv6=" + c.TunnelIPv6,
		"-local-cidrs=" + strings.Join(c.LocalCIDRs, ","),
		"-tunnel-driver=" + c.TunnelDriver,
		"-tunnel-outer-family=" + c.TunnelOuterFamily,
		"-fou-port-ipv4=" + strconv.Itoa(c.FOUPortIPv4),
		"-fou-port-ipv6=" + strconv.Itoa(c.FOUPortIPv6),
		"-gue-port=" + strconv.Itoa(c.GUEPort),
		"-vxlan-id=" + strconv.Itoa(c.VXLANID),
		"-vxlan-port=" + strconv.Itoa(c.VXLANPort),
		"-tunnel-mtu=" + strconv.Itoa(c.TunnelMTU),
		"-tunnel-timeout=" + c.TunnelTimeout.String(),
	}
}

// ResolvedClientArgs holds the typed values of ClientArgs.
type ResolvedClientArgs struct {
	LocalCIDRs []netip.Prefix
	Addr       addr.Config
	// PodCIDRIPv4 and PodCIDRIPv6 are the cluster pod CIDRs, the zero prefix when a
	// flag is empty.
	PodCIDRIPv4, PodCIDRIPv6 netip.Prefix
	// OuterFamily is the family of the outer packets.
	OuterFamily addr.Family
	// Tunnel is the driver configuration. Its Families are the families of Addr.
	Tunnel tunnel.Config
}

func (c ClientArgs) resolve(errs *errList) ResolvedClientArgs {
	var r ResolvedClientArgs
	r.LocalCIDRs = parsePrefixes("local-cidrs", c.LocalCIDRs, errs)
	r.Addr = c.Addressing.resolve(r.LocalCIDRs, errs)
	c.resolveTunnel(&r, errs)
	return r
}

// resolvePodCIDRs parses the pod CIDRs and requires the one of the outer family,
// which the client holds the gateway pod IP against.
func (c ClientArgs) resolvePodCIDRs(r *ResolvedClientArgs, errs *errList) {
	r.PodCIDRIPv6 = parsePodCIDRIPv6(c.PodCIDRIPv6, errs)
	// The addressing parses -pod-cidr-ipv4 while the IPv4 tunnel is on.
	r.PodCIDRIPv4 = r.Addr.PodCIDRIPv4
	if c.TunnelIPv4 == "" {
		r.PodCIDRIPv4 = parsePodCIDRIPv4(c.PodCIDRIPv4, errs)
	}
	switch {
	case r.OuterFamily == addr.IPv4 && c.PodCIDRIPv4 == "":
		errs.addf("-pod-cidr-ipv4 is required while -tunnel-outer-family is ipv4")
	case r.OuterFamily == addr.IPv6 && c.PodCIDRIPv6 == "":
		errs.addf("-pod-cidr-ipv6 is required while -tunnel-outer-family is ipv6")
	}
}

func (c ClientArgs) resolveTunnel(r *ResolvedClientArgs, errs *errList) {
	driverOK := tunnel.IsName(c.TunnelDriver)
	if !driverOK {
		errs.addf("-tunnel-driver %q: want one of %s", c.TunnelDriver, strings.Join(tunnel.Names(), ", "))
	}
	outer, err := addr.ParseFamily(c.TunnelOuterFamily)
	if err != nil {
		errs.addf("-tunnel-outer-family: %w", err)
	}
	r.OuterFamily = outer
	c.resolvePodCIDRs(r, errs)

	for _, p := range []struct {
		flag string
		n    int
	}{{"fou-port-ipv4", c.FOUPortIPv4}, {"fou-port-ipv6", c.FOUPortIPv6}, {"gue-port", c.GUEPort}, {"vxlan-port", c.VXLANPort}} {
		checkPort(p.flag, p.n, errs)
	}
	if c.VXLANID < 0 || c.VXLANID >= 1<<24 {
		errs.addf("-vxlan-id %d: want 0 to 16777215", c.VXLANID)
	}
	switch {
	case c.TunnelMTU < 0 || c.TunnelMTU > 65535, c.TunnelMTU != 0 && c.TunnelMTU < minMTU:
		errs.addf("-tunnel-mtu %d: want %d to 65535", c.TunnelMTU, minMTU)
	case c.TunnelMTU != 0 && c.TunnelMTU < tunnel.MinIPv6MTU && r.Addr.Has(addr.IPv6):
		errs.addf("-tunnel-mtu %d is below %d, which IPv6 needs, raise it or set -tunnel-ipv6=\"\"", c.TunnelMTU, tunnel.MinIPv6MTU)
	}
	if c.TunnelTimeout < 2*ClientPollInterval {
		errs.addf("-tunnel-timeout %s: want at least %s, two poll intervals", c.TunnelTimeout, 2*ClientPollInterval)
	}
	r.Tunnel = tunnel.Config{
		OuterFamily: outer,
		Families:    r.Addr.Active(),
		FOUPortIPv4: uint16(c.FOUPortIPv4), FOUPortIPv6: uint16(c.FOUPortIPv6),
		GUEPort: uint16(c.GUEPort), VXLANPort: uint16(c.VXLANPort),
		VXLANID: uint32(c.VXLANID),
	}
	if !driverOK || outer == 0 || len(r.Tunnel.Families) == 0 {
		return
	}
	if err := tunnel.CheckFamilies(c.TunnelDriver, outer, r.Tunnel.Families); err != nil {
		errs.addf("-tunnel-driver: %w", err)
	}
	seen := map[uint16]bool{}
	for _, p := range tunnel.PortsFor(c.TunnelDriver, r.Tunnel) {
		if seen[p.Number] {
			errs.addf("-tunnel-driver %s: UDP port %d is used twice", c.TunnelDriver, p.Number)
		}
		seen[p.Number] = true
	}
}

// GatewayIPsFlag is the name of the client flag that carries the cluster IPs of the
// gateway Service.
const GatewayIPsFlag = "gateway-ips"

// WireDigestFlag is the name of the client flag that carries the wire digest.
const WireDigestFlag = "wire-digest"

// Client is the flag set of `podexit client`. The controller renders it per pod: the
// shared flags, the cluster IPs of the gateway Service and what the annotations of
// the pod say.
type Client struct {
	ClientArgs
	// GatewayIPs are the cluster IPs of the gateway Service, where the client asks
	// for the gateway pod addresses.
	GatewayIPs List
	// WireDigest is the wire digest the sidecar was rendered for. The client
	// refuses a gateway that answers with another one.
	WireDigest string
	// Families are the inner families this pod routes, all active ones if empty.
	Families List
	// StaticIPv4 and StaticIPv6 are the static tunnel addresses of the pod, empty
	// if it takes the one derived from its pod IP.
	StaticIPv4, StaticIPv6 string
	// Probe makes the process a startup probe: it asks the running client whether
	// its first tunnel is up, and exits 0 if so. The other flags are not needed.
	Probe bool
}

// ProbeArg is the argument of the startup probe command.
const ProbeArg = "-probe"

// Register adds the flags to fs.
func (c *Client) Register(fs *flag.FlagSet) {
	c.ClientArgs.Register(fs)
	fs.Var(&c.GatewayIPs, GatewayIPsFlag, "comma separated cluster IPs of the gateway Service, required")
	fs.StringVar(&c.WireDigest, WireDigestFlag, "", "wire digest of the controller that rendered this sidecar, a gateway with another one is refused, required")
	fs.Var(&c.Families, "families", "comma separated inner families of this pod, all active ones if empty")
	fs.StringVar(&c.StaticIPv4, "static-ipv4", "", "static IPv4 tunnel address of this pod, derived from the pod IP if empty")
	fs.StringVar(&c.StaticIPv6, "static-ipv6", "", "static IPv6 tunnel address of this pod, derived from the pod IP if empty")
	fs.BoolVar(&c.Probe, "probe", false, "check a running client and exit 0 once its first tunnel is up, used as startup probe")
}

// ResolvedClient holds the checked values of Client.
type ResolvedClient struct {
	Flags Client
	// Version is the version of the running binary, set by main.
	Version string
	ResolvedClientArgs
	GatewayIPs []netip.Addr
	// Families are the inner families this pod routes, within the active ones.
	Families []addr.Family
	// Static are the static tunnel addresses by family.
	Static map[addr.Family]netip.Addr
}

// Resolve checks the flags and returns the typed values. With -probe nothing else
// is checked.
func (c Client) Resolve() (*ResolvedClient, error) {
	if c.Probe {
		return &ResolvedClient{Flags: c}, nil
	}
	var errs errList
	r := &ResolvedClient{Flags: c, ResolvedClientArgs: c.resolve(&errs), Static: map[addr.Family]netip.Addr{}}
	if len(c.GatewayIPs) == 0 {
		errs.addf("-%s is required", GatewayIPsFlag)
	}
	r.GatewayIPs = parseAddrs(GatewayIPsFlag, c.GatewayIPs, &errs)
	if c.WireDigest == "" {
		errs.addf("-%s is required", WireDigestFlag)
	}

	r.Families = r.Addr.Active()
	if len(c.Families) > 0 {
		r.Families = nil
		for _, s := range c.Families {
			f, err := addr.ParseFamily(s)
			switch {
			case err != nil:
				errs.addf("-families: %w", err)
			case !r.Addr.Has(f):
				errs.addf("-families lists %s, which the tunnel does not carry", f)
			default:
				r.Families = append(r.Families, f)
			}
		}
	}
	for _, s := range []struct {
		flag string
		fam  addr.Family
		v    string
	}{{"static-ipv4", addr.IPv4, c.StaticIPv4}, {"static-ipv6", addr.IPv6, c.StaticIPv6}} {
		if s.v == "" {
			continue
		}
		a, err := parseAddr(s.v)
		if err != nil || addr.FamilyOf(a) != s.fam {
			errs.addf("-%s %q is not an %s address", s.flag, s.v, s.fam)
			continue
		}
		r.Static[s.fam] = a
	}
	if err := errs.err(); err != nil {
		return nil, err
	}
	return r, nil
}

// Validate checks the flags.
func (c Client) Validate() error {
	_, err := c.Resolve()
	return err
}
