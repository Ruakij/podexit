// SPDX-License-Identifier: GPL-3.0-only

package nft

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/Ruakij/podexit/internal/addr"
)

// Set names of the client table.
const (
	clientGateways = "gateways"
	clientCluster  = "cluster"
	clientTunnels  = "tunnel_ifs"
	clientTunPorts = "tunnel_ports"
	clientND       = "nd_dests"
)

// priorityMangle is the hook priority of the mangle chains, before the filter chains.
const priorityMangle = -150

// ndDests are the destinations of neighbour and router discovery: link-local
// unicast, the solicited-node multicast range, all nodes and all routers.
var ndDests = []netip.Prefix{
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff02::1:ff00:0/104"),
	netip.MustParsePrefix("ff02::1/128"),
	netip.MustParsePrefix("ff02::2/128"),
}

// RenderClient turns a spec into the leak lock, the rule set of table inet
// podexit-client. The tunnel ports and protocols are open to the gateway IPs.
// Output and forward drop everything the rules do not allow. The input chain
// accepts by default and only drops tunnel packets that do not come from a gateway
// (all of them while the gateway set is empty), so the lock never blocks what else
// reaches the pod.
func RenderClient(s ClientSpec) (Ruleset, error) {
	pod := s.PodInterface
	if pod == "" {
		pod = DefaultPodInterface
	}
	var errs []error
	if !validIfName(pod) {
		errs = append(errs, fmt.Errorf("pod interface %q is not a valid interface name", pod))
	}
	for _, d := range s.TunnelDevices {
		if !validIfName(d) {
			errs = append(errs, fmt.Errorf("tunnel device %q is not a valid interface name", d))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return Ruleset{}, err
	}

	rs := Ruleset{Name: ClientTable}
	var tunnels []entry
	for _, d := range s.TunnelDevices {
		tunnels = append(tunnels, entry{key: []val{vIf(d)}})
	}
	var ports []entry
	for _, p := range s.TunnelPorts {
		ports = append(ports, entry{key: []val{vPort(p)}})
	}
	byFamily := func(what string, as []netip.Addr) (map[addr.Family][]entry, error) {
		out := map[addr.Family][]entry{}
		for _, a := range as {
			if !a.IsValid() {
				return nil, fmt.Errorf("invalid %s IP", what)
			}
			f := addr.FamilyOf(a)
			out[f] = append(out[f], entry{key: []val{vAddr(a)}})
		}
		return out, nil
	}
	gws, err := byFamily("gateway", s.GatewayIPs)
	if err != nil {
		return Ruleset{}, err
	}
	for _, b := range []struct {
		name string
		key  KeyType
		es   []entry
	}{
		{clientTunnels, TypeIfName, tunnels},
		{clientTunPorts, TypePort, ports},
		{clientGateways + "4", TypeIPv4, gws[addr.IPv4]},
		{clientGateways + "6", TypeIPv6, gws[addr.IPv6]},
	} {
		set, err := buildSet(b.name, []KeyType{b.key}, "", b.es)
		if err != nil {
			return Ruleset{}, err
		}
		rs.Sets = append(rs.Sets, set)
	}
	for _, f := range addr.Families {
		var ps []netip.Prefix
		for _, p := range s.ClusterCIDRs {
			if addr.FamilyOf(p.Addr()) == f {
				ps = append(ps, p)
			}
		}
		if len(ps) > 0 {
			rs.Sets = append(rs.Sets, intervalSet(clientCluster+famDigit(f), keyType(f), ps))
		}
	}
	rs.Sets = append(rs.Sets, intervalSet(clientND, TypeIPv6, ndDests))
	has := func(name string) bool {
		for _, set := range rs.Sets {
			if set.Name == name && len(set.Elements) > 0 {
				return true
			}
		}
		return false
	}

	out := Chain{Name: "output", Type: "filter", Hook: "output", Policy: "drop"}
	out.Rules = append(out.Rules,
		rule(Is(OIfName, "lo"), Accept),
		rule(In(clientTunnels, OIfName), Accept),
		rule(Is(OIfName, pod), CTMatch{Key: "state", Flags: []string{"established", "related"}}, Accept),
	)
	for _, f := range addr.Families {
		if has(clientCluster + famDigit(f)) {
			out.Rules = append(out.Rules, rule(Is(OIfName, pod), In(clientCluster+famDigit(f), daddr(f)), Accept))
		}
	}
	// Neighbour and router discovery, so the pod network keeps working without a
	// cluster CIDR for them. Nothing else is link-local: another protocol to a
	// neighbour on the pod interface would bypass the tunnel.
	out.Rules = append(out.Rules,
		rule(Is(OIfName, pod), Is(ICMP6Type, "nd-router-solicit", "nd-neighbor-solicit", "nd-neighbor-advert"), In(clientND, IP6Daddr), Accept),
	)
	for _, f := range addr.Families {
		if !has(clientGateways + famDigit(f)) {
			continue
		}
		gw := In(clientGateways+famDigit(f), daddr(f))
		if has(clientTunPorts) {
			out.Rules = append(out.Rules, rule(Is(OIfName, pod), gw, In(clientTunPorts, UDPDport), Accept))
		}
		if len(s.TunnelProtocols) > 0 {
			protos := make([]string, len(s.TunnelProtocols))
			for i, p := range s.TunnelProtocols {
				protos[i] = strconv.Itoa(int(p))
			}
			out.Rules = append(out.Rules, rule(Is(OIfName, pod), gw, Is(L4Proto, protos...), Accept))
		}
	}
	rs.Chains = []Chain{out}
	if s.ReplyMark != 0 {
		rs.Chains = append(rs.Chains, replyChains(pod, s.ReplyMark)...)
	}
	if in := clientInput(s, pod); len(in.Rules) > 0 {
		rs.Chains = append(rs.Chains, in)
	}
	rs.Chains = append(rs.Chains, Chain{Name: "forward", Type: "filter", Hook: "forward", Policy: "drop"})
	return rs, nil
}

// replyChains returns the chains that route the answers of marked connections
// by the table of the reply mark.
func replyChains(pod string, bits uint32) []Chain {
	// The mark is set before the routing decision of the reply, so the route
	// chain makes the kernel look the route up again.
	return []Chain{
		{Name: "reply_mark", Type: "filter", Hook: "prerouting", Priority: priorityMangle, Policy: "accept", Rules: []Rule{
			rule(Is(IIfName, pod), CTMatch{Key: "state", Flags: []string{"new"}}, CTMarkSet{Bits: bits}),
		}},
		{Name: "reply_route", Type: "route", Hook: "output", Priority: priorityMangle, Policy: "accept", Rules: []Rule{
			rule(CTMarkHas{Bits: bits}, MarkSetBits{Bits: bits}),
		}},
	}
}

// clientInput drops the tunnel packets that arrive on the pod interface from
// anyone but the gateway. The tunnel devices accept what the ports and protocols
// deliver, so another pod could otherwise inject traffic into the tunnel.
func clientInput(s ClientSpec, pod string) Chain {
	in := Chain{Name: "input", Type: "filter", Hook: "input", Policy: "accept"}
	for _, f := range addr.Families {
		notGW := NotIn(clientGateways+famDigit(f), saddr(f))
		if len(s.TunnelPorts) > 0 {
			in.Rules = append(in.Rules, rule(Is(IIfName, pod), notGW, In(clientTunPorts, UDPDport), Drop))
		}
		if len(s.TunnelProtocols) > 0 {
			protos := make([]string, len(s.TunnelProtocols))
			for i, p := range s.TunnelProtocols {
				protos[i] = strconv.Itoa(int(p))
			}
			in.Rules = append(in.Rules, rule(Is(IIfName, pod), notGW, Is(L4Proto, protos...), Drop))
		}
	}
	return in
}
