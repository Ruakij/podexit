// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"flag"
	"net/netip"

	"github.com/Ruakij/podexit/internal/addr"
)

// Defaults of the tunnel prefixes. 198.18.0.0/15 is the RFC 2544 benchmarking range
// and fits the k3s default pod CIDR 10.42.0.0/16. fdd1:f776:87a9::/64 is an RFC 4193
// unique local prefix with a random global ID, fixed here so every release agrees on it.
// The controller checks at startup that the prefixes overlap no network of the cluster.
const (
	DefaultTunnelIPv4 = "198.18.0.0/15"
	DefaultTunnelIPv6 = "fdd1:f776:87a9::/64"
)

// Addressing are the flags of the tunnel address scheme. The gateway and the
// controller take the same ones: the gateway to map pods, the controller to check static
// addresses and to set the pod DNS servers.
type Addressing struct {
	PodCIDRIPv4 string
	TunnelIPv4  string
	TunnelIPv6  string
}

// Register adds the flags to fs, with the defaults as values.
func (a *Addressing) Register(fs *flag.FlagSet) {
	fs.StringVar(&a.PodCIDRIPv4, "pod-cidr-ipv4", "", "cluster pod CIDR the IPv4 tunnel mirrors, required while the IPv4 tunnel is on")
	fs.StringVar(&a.TunnelIPv4, "tunnel-ipv4", DefaultTunnelIPv4, "IPv4 tunnel prefix, exactly one bit shorter than -pod-cidr-ipv4; empty switches IPv4 off")
	fs.StringVar(&a.TunnelIPv6, "tunnel-ipv6", DefaultTunnelIPv6, "IPv6 tunnel prefix, a /64; empty switches IPv6 off")
}

// resolve checks the prefixes against each other and against the local CIDRs. It
// returns the zero Config if there are errors.
func (a Addressing) resolve(local []netip.Prefix, errs *errList) addr.Config {
	var pod, t4, t6 netip.Prefix
	parseErr := false
	one := func(flagName, s string, dst *netip.Prefix) {
		if s == "" {
			return
		}
		p, err := parsePrefix(s)
		if err != nil {
			errs.addf("-%s: %w", flagName, err)
			parseErr = true
			return
		}
		*dst = p
	}
	one("tunnel-ipv4", a.TunnelIPv4, &t4)
	one("tunnel-ipv6", a.TunnelIPv6, &t6)
	if a.TunnelIPv4 != "" {
		if a.PodCIDRIPv4 == "" {
			errs.addf("-pod-cidr-ipv4 is required while -tunnel-ipv4 is set")
			parseErr = true
		}
		one("pod-cidr-ipv4", a.PodCIDRIPv4, &pod)
	}
	for _, o := range []struct {
		flag string
		p    netip.Prefix
		want int
	}{{"tunnel-ipv4", t4, 32}, {"tunnel-ipv6", t6, 128}} {
		if o.p.IsValid() && o.p.Addr().BitLen() != o.want {
			errs.addf("-%s %s is of the wrong family", o.flag, o.p)
			parseErr = true
		}
	}
	if pod.IsValid() && !pod.Addr().Is4() {
		errs.addf("-pod-cidr-ipv4 %s is not an IPv4 prefix", pod)
		parseErr = true
	}
	if parseErr {
		return addr.Config{}
	}

	var overlaps bool
	for _, t := range []struct {
		flag string
		p    netip.Prefix
	}{{"tunnel-ipv4", t4}, {"tunnel-ipv6", t6}} {
		if !t.p.IsValid() {
			continue
		}
		if pod.IsValid() && t.p.Overlaps(pod) {
			errs.addf("-%s %s overlaps -pod-cidr-ipv4 %s", t.flag, t.p, pod)
			overlaps = true
		}
		for _, l := range local {
			if t.p.Overlaps(l) {
				errs.addf("-%s %s overlaps -local-cidrs entry %s", t.flag, t.p, l)
				overlaps = true
			}
		}
	}

	cfg, err := addr.New(pod, t4, t6)
	if err != nil {
		errs.add(err)
		return addr.Config{}
	}
	if overlaps {
		return addr.Config{}
	}
	return cfg
}
