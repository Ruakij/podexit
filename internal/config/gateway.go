// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/resolv"
)

// Exit modes.
const (
	ExitVPN    = "vpn"
	ExitDirect = "direct"
)

// NAT modes of -nat.
const (
	NATMasquerade = "masquerade"
	NATSNAT       = "snat"
	NATNone       = "none"
)

const (
	// DefaultVPNInterface is the exit interface in vpn mode when -vpn-interface is empty.
	DefaultVPNInterface = "tun0"
	// DefaultDNSUpstream is the resolver of the VPN client container, used in vpn
	// mode when -dns-upstream is empty.
	DefaultDNSUpstream = "127.0.0.1:53"
	// DefaultDNSZone is the zone of the pod names the gateway answers.
	DefaultDNSZone = "podexit.internal"
	// DefaultDNSLocalDomain is the cluster domain.
	DefaultDNSLocalDomain = "cluster.local"
)

// Gateway is the flag set of `podexit gateway`.
type Gateway struct {
	Shared

	Exit             string
	VPNInterface     string
	RoutedNamespaces List

	// DNSKubernetes are the kube-dns addresses of both families. DNSKubernetesFile
	// names a file with them, one per line, that is read while DNSKubernetes is empty.
	DNSKubernetes     List
	DNSKubernetesFile string
	DNSLocalDomains   List
	DNSUpstream       string
	DNSZone           string

	PeerTraffic string
	NAT         string

	VPNEndpoints List
	VPNPorts     List
	ForwardAllow RepeatedList

	// PodCIDRIPv6 and ServiceCIDRs only select the reverse DNS names that the
	// Kubernetes DNS servers answer. The pod CIDR of IPv4 is -pod-cidr-ipv4.
	PodCIDRIPv6  string
	ServiceCIDRs List

	// APIServerCIDRs are the addresses of the API server the gateway may reach over
	// the pod interface in vpn mode. When empty, the gateway reads the ClusterIP of
	// default/kubernetes and its endpoints at startup instead.
	APIServerCIDRs List

	// Kubeconfig is the client configuration of the API server, the in-cluster one if empty.
	Kubeconfig   string
	HealthListen string
}

// Register adds the flags to fs, with the defaults as values.
func (g *Gateway) Register(fs *flag.FlagSet) {
	g.Shared.Register(fs)

	fs.StringVar(&g.Exit, "exit", ExitVPN, "exit mode: vpn (a VPN client container owns the exit interface) or direct (eth0 is the exit)")
	fs.StringVar(&g.VPNInterface, "vpn-interface", "", "name of the VPN interface, "+DefaultVPNInterface+" if empty; vpn mode only")
	fs.Var(&g.RoutedNamespaces, "routed-namespaces", "comma separated namespaces whose pods are routed through this gateway, required")

	fs.Var(&g.DNSKubernetes, "dns-kubernetes", "comma separated kube-dns addresses of both families")
	fs.StringVar(&g.DNSKubernetesFile, "dns-kubernetes-file", "", "file with the kube-dns addresses, one per line (written by gateway-sysctl -nameservers-file), read while -dns-kubernetes is empty")
	fs.Var(&g.DNSLocalDomains, "dns-local-domains", "comma separated domains answered by -dns-kubernetes")
	_ = g.DNSLocalDomains.Set(DefaultDNSLocalDomain)
	fs.StringVar(&g.DNSUpstream, "dns-upstream", "", "resolver for all other names, ip or ip:port; if empty "+DefaultDNSUpstream+" in vpn mode and the first -dns-kubernetes address in direct mode")
	fs.StringVar(&g.DNSZone, "dns-zone", DefaultDNSZone, "zone of the names the gateway answers for routed pods")

	fs.StringVar(&g.PeerTraffic, "peer-traffic", string(annot.ScopeNone), "widest scope of pod to pod traffic through the tunnel: none, workload, namespace, cluster")
	fs.StringVar(&g.NAT, "nat", NATMasquerade, "source NAT out of the exit: masquerade, none or snat:<ipv4>,<ipv6>")

	fs.Var(&g.VPNEndpoints, "vpn-endpoints", "comma separated VPN server addresses that may be reached outside the VPN, empty blocks all egress outside the VPN; vpn mode only")
	fs.Var(&g.VPNPorts, "vpn-ports", "comma separated ports on -vpn-endpoints; vpn mode only")
	fs.Var(&g.ForwardAllow, "forward-allow", "grant a ServiceAccount inbound forwards, <namespace>/<serviceaccount>=<proto>/<port>[@4|@6][+...], repeatable")

	fs.StringVar(&g.PodCIDRIPv6, "pod-cidr-ipv6", "", "cluster pod CIDR of IPv6, its reverse names are answered by -dns-kubernetes; optional")
	fs.Var(&g.ServiceCIDRs, "service-cidr", "comma separated service CIDRs, their reverse names are answered by -dns-kubernetes; optional")

	fs.Var(&g.APIServerCIDRs, "api-server-cidrs", "comma separated CIDRs of the API server that the gateway reaches over the pod network in vpn mode, read from default/kubernetes at startup if empty")
	fs.StringVar(&g.Kubeconfig, "kubeconfig", "", "kubeconfig file for the API server, the in-cluster configuration if empty")
	fs.StringVar(&g.HealthListen, "health-listen", DefaultHealthListen, "address to serve the plain HTTP /healthz and /readyz probes on")
}

// ForwardAllowEntry grants the pods of one ServiceAccount a set of ports.
type ForwardAllowEntry struct {
	Namespace      string
	ServiceAccount string
	Ports          []annot.Port
}

// NAT is the parsed -nat.
type NAT struct {
	Mode string
	// IPv4 and IPv6 are the SNAT sources, set for NATSNAT only.
	IPv4, IPv6 netip.Addr
}

// ResolvedGateway holds the checked values of Gateway.
type ResolvedGateway struct {
	// Flags is the raw flag struct, for the values that need no parsing.
	Flags Gateway
	// Version is the version of the running binary, set by main.
	Version string
	ResolvedClientArgs

	DNSKubernetes []netip.Addr
	// APIServerCIDRs is the parsed -api-server-cidrs.
	APIServerCIDRs []netip.Prefix
	Namespaces     []string

	Exit string
	// VPNInterface is the exit interface in vpn mode, empty in direct mode.
	VPNInterface string
	VPNEndpoints []netip.Addr
	VPNPorts     []uint16

	DNSUpstream netip.AddrPort
	PeerTraffic annot.Scope
	NAT         NAT

	ForwardAllow []ForwardAllowEntry

	// KubernetesReverse are the pod and service CIDRs whose reverse names the
	// Kubernetes DNS servers answer.
	KubernetesReverse []netip.Prefix
	// HealthPort is the port of -health-listen. The gateway nftables accept it.
	HealthPort uint16
}

// Validate checks the flags without touching the kernel.
func (g Gateway) Validate() error {
	_, err := g.Resolve()
	return err
}

// Resolve checks the flags and returns the typed values. It reports every
// structural error at once, joined. Facts that need the kernel (loaded modules, the
// gateway pod IPv6 address, disable_ipv6, the exit MTU) are checked later by the
// gateway.
func (g Gateway) Resolve() (*ResolvedGateway, error) {
	var errs errList
	r := &ResolvedGateway{Flags: g}
	r.ResolvedClientArgs = g.resolve(&errs)
	r.DNSKubernetes = g.resolveKubernetesDNS(&errs)
	r.APIServerCIDRs = parsePrefixes("api-server-cidrs", g.APIServerCIDRs, &errs)

	switch g.Exit {
	case ExitVPN, ExitDirect:
	default:
		errs.addf("-exit %q: want %s or %s", g.Exit, ExitVPN, ExitDirect)
	}
	r.Exit = g.Exit

	r.Namespaces = g.resolveNamespaces(&errs)
	g.resolveExit(r, &errs)
	g.resolveDNS(r, &errs)

	if scope, err := annot.ParseScope(g.PeerTraffic); err != nil {
		errs.addf("-peer-traffic: %w", err)
	} else {
		r.PeerTraffic = scope
	}
	r.NAT = g.resolveNAT(r.Addr, &errs)
	r.ForwardAllow = g.resolveForwardAllow(r.Namespaces, &errs)

	r.KubernetesReverse = g.resolveKubernetesReverse(&errs)
	if len(r.KubernetesReverse) > 0 && len(r.DNSKubernetes) == 0 {
		errs.addf("-dns-kubernetes is required while pod or service CIDRs are set")
	}
	if _, port, err := net.SplitHostPort(g.HealthListen); err != nil {
		errs.addf("-health-listen %q: want [host]:port", g.HealthListen)
	} else if r.HealthPort, err = parsePort(port); err != nil {
		errs.addf("-health-listen %q: %w", g.HealthListen, err)
	}

	if err := errs.err(); err != nil {
		return nil, err
	}
	return r, nil
}

// resolveKubernetesReverse returns the CIDRs of -pod-cidr-ipv4, -pod-cidr-ipv6 and
// -service-cidr. -pod-cidr-ipv4 is checked by the Addressing.
func (g Gateway) resolveKubernetesReverse(errs *errList) []netip.Prefix {
	var out []netip.Prefix
	if p, err := parsePrefix(g.PodCIDRIPv4); g.PodCIDRIPv4 != "" && err == nil {
		out = append(out, p)
	}
	if g.PodCIDRIPv6 != "" {
		if p, err := parsePrefix(g.PodCIDRIPv6); err != nil {
			errs.addf("-pod-cidr-ipv6: %w", err)
		} else if !p.Addr().Is6() {
			errs.addf("-pod-cidr-ipv6 %s is not an IPv6 prefix", p)
		} else {
			out = append(out, p)
		}
	}
	return append(out, parsePrefixes("service-cidr", g.ServiceCIDRs, errs)...)
}

// resolveKubernetesDNS returns -dns-kubernetes, or the addresses in
// -dns-kubernetes-file while the flag is empty.
func (g Gateway) resolveKubernetesDNS(errs *errList) []netip.Addr {
	if len(g.DNSKubernetes) == 0 && g.DNSKubernetesFile != "" {
		list, err := resolv.ReadList(g.DNSKubernetesFile)
		if err != nil {
			errs.addf("-dns-kubernetes-file: %w", err)
		}
		return list
	}
	return parseAddrs("dns-kubernetes", g.DNSKubernetes, errs)
}

func (g Gateway) resolveNamespaces(errs *errList) []string {
	if len(g.RoutedNamespaces) == 0 {
		errs.addf("-routed-namespaces is required")
	}
	seen := map[string]bool{}
	for _, ns := range g.RoutedNamespaces {
		if msgs := validation.IsDNS1123Label(ns); len(msgs) > 0 {
			errs.addf("-routed-namespaces entry %q is not a namespace name: %s", ns, strings.Join(msgs, ", "))
		}
		if seen[ns] {
			errs.addf("-routed-namespaces lists %q twice", ns)
		}
		seen[ns] = true
	}
	return append([]string(nil), g.RoutedNamespaces...)
}

func (g Gateway) resolveExit(r *ResolvedGateway, errs *errList) {
	if g.Exit == ExitDirect {
		for _, f := range []struct {
			name string
			set  bool
		}{
			{"vpn-interface", g.VPNInterface != ""},
			{"vpn-endpoints", len(g.VPNEndpoints) > 0},
			{"vpn-ports", len(g.VPNPorts) > 0},
		} {
			if f.set {
				errs.addf("-%s is set but -exit is %s, there is no VPN", f.name, ExitDirect)
			}
		}
		return
	}

	r.VPNInterface = g.VPNInterface
	if r.VPNInterface == "" {
		r.VPNInterface = DefaultVPNInterface
	}
	if len(r.VPNInterface) > 15 || strings.ContainsAny(r.VPNInterface, "/ \t\n") {
		errs.addf("-vpn-interface %q is not a valid interface name", r.VPNInterface)
	}

	r.VPNEndpoints = parseAddrs("vpn-endpoints", g.VPNEndpoints, errs)
	for _, s := range g.VPNPorts {
		p, err := parsePort(s)
		if err != nil {
			errs.addf("-vpn-ports: %w", err)
			continue
		}
		r.VPNPorts = append(r.VPNPorts, p)
	}
	if (len(g.VPNEndpoints) == 0) != (len(g.VPNPorts) == 0) {
		errs.addf("-vpn-endpoints and -vpn-ports must be set together, both empty blocks all egress outside the VPN")
	}
}

func (g Gateway) resolveDNS(r *ResolvedGateway, errs *errList) {
	for _, d := range g.DNSLocalDomains {
		if msgs := validation.IsDNS1123Subdomain(d); len(msgs) > 0 {
			errs.addf("-dns-local-domains entry %q is not a domain: %s", d, strings.Join(msgs, ", "))
		}
	}
	zone := strings.Trim(g.DNSZone, ".")
	if msgs := validation.IsDNS1123Subdomain(zone); len(msgs) > 0 {
		errs.addf("-dns-zone %q is not a domain: %s", g.DNSZone, strings.Join(msgs, ", "))
	}

	up := g.DNSUpstream
	if up == "" {
		if g.Exit == ExitDirect {
			// The cluster DNS forwards the names outside the cluster, and the gateway
			// reaches it as any pod does.
			if len(r.DNSKubernetes) == 0 {
				errs.addf("-dns-upstream is required with -exit %s without -dns-kubernetes or -dns-kubernetes-file, there is no VPN resolver", ExitDirect)
				return
			}
			r.DNSUpstream = netip.AddrPortFrom(r.DNSKubernetes[0], 53)
			return
		}
		up = DefaultDNSUpstream
	}
	ap, err := parseUpstream(up)
	if err != nil {
		errs.addf("-dns-upstream: %w", err)
		return
	}
	r.DNSUpstream = ap
	if g.Exit == ExitVPN && !ap.Addr().IsLoopback() {
		for _, l := range r.LocalCIDRs {
			if l.Contains(ap.Addr()) {
				errs.addf("-dns-upstream %s is inside -local-cidrs entry %s, so non-local names would leave outside the VPN", ap, l)
			}
		}
	}
}

// parseUpstream parses "ip", "ip:port", "[ip]:port" and defaults the port to 53.
func parseUpstream(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 || ap.Addr().Is4In6() {
			return netip.AddrPort{}, fmt.Errorf("%q: want an IP address with an optional port", s)
		}
		return ap, nil
	}
	host := strings.Trim(s, "[]")
	if a, err := parseAddr(host); err == nil {
		return netip.AddrPortFrom(a, 53), nil
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return netip.AddrPort{}, fmt.Errorf("%q: the host must be an IP address, the gateway has no resolver to look a name up", s)
	}
	return netip.AddrPort{}, fmt.Errorf("%q: want an IP address with an optional port", s)
}

func (g Gateway) resolveNAT(cfg addr.Config, errs *errList) NAT {
	switch {
	case g.NAT == NATMasquerade || g.NAT == NATNone:
		return NAT{Mode: g.NAT}
	case strings.HasPrefix(g.NAT, NATSNAT+":"):
		v4s, v6s, _ := strings.Cut(strings.TrimPrefix(g.NAT, NATSNAT+":"), ",")
		n := NAT{Mode: NATSNAT}
		for _, f := range []struct {
			fam addr.Family
			s   string
			dst *netip.Addr
		}{{addr.IPv4, strings.TrimSpace(v4s), &n.IPv4}, {addr.IPv6, strings.TrimSpace(v6s), &n.IPv6}} {
			if f.s == "" {
				if cfg.Has(f.fam) {
					errs.addf("-nat %q: the %s tunnel is on, so snat needs an %s address", g.NAT, f.fam, f.fam)
				}
				continue
			}
			a, err := parseAddr(f.s)
			if err != nil || addr.FamilyOf(a) != f.fam {
				errs.addf("-nat %q: %q is not an %s address", g.NAT, f.s, f.fam)
				continue
			}
			*f.dst = a
		}
		return n
	}
	errs.addf("-nat %q: want %s, %s or %s:<ipv4>,<ipv6>", g.NAT, NATMasquerade, NATNone, NATSNAT)
	return NAT{}
}

func (g Gateway) resolveForwardAllow(namespaces []string, errs *errList) []ForwardAllowEntry {
	routed := map[string]bool{}
	for _, ns := range namespaces {
		routed[ns] = true
	}
	var out []ForwardAllowEntry
	seen := map[string]bool{}
	for _, s := range g.ForwardAllow.Items {
		e, err := ParseForwardAllow(s)
		if err != nil {
			errs.addf("-forward-allow: %w", err)
			continue
		}
		key := e.Namespace + "/" + e.ServiceAccount
		if seen[key] {
			errs.addf("-forward-allow lists %s twice, put all its ports in one entry", key)
			continue
		}
		seen[key] = true
		if !routed[e.Namespace] {
			errs.addf("-forward-allow %q: namespace %s is not in -routed-namespaces", s, e.Namespace)
			continue
		}
		out = append(out, e)
	}
	return out
}

// ParseForwardAllow parses "<namespace>/<serviceaccount>=<ports>" with ports like
// "tcp/6517+udp/6517" and an optional "@4" or "@6" per port.
func ParseForwardAllow(s string) (ForwardAllowEntry, error) {
	who, ports, ok := strings.Cut(s, "=")
	if !ok {
		return ForwardAllowEntry{}, fmt.Errorf("%q: want <namespace>/<serviceaccount>=<ports>", s)
	}
	ns, sa, ok := strings.Cut(who, "/")
	if !ok {
		return ForwardAllowEntry{}, fmt.Errorf("%q: want <namespace>/<serviceaccount>=<ports>", s)
	}
	if msgs := validation.IsDNS1123Label(ns); len(msgs) > 0 {
		return ForwardAllowEntry{}, fmt.Errorf("%q: invalid namespace: %s", s, strings.Join(msgs, ", "))
	}
	if msgs := validation.IsDNS1123Subdomain(sa); len(msgs) > 0 {
		return ForwardAllowEntry{}, fmt.Errorf("%q: invalid ServiceAccount name: %s", s, strings.Join(msgs, ", "))
	}
	ps, err := annot.ParsePorts(ports, "+")
	if err != nil {
		return ForwardAllowEntry{}, fmt.Errorf("%q: %w", s, err)
	}
	return ForwardAllowEntry{Namespace: ns, ServiceAccount: sa, Ports: ps}, nil
}
