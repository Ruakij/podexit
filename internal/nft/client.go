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
	clientPorts    = "ports"
)

// RenderClient turns a spec into the leak lock, the rule set of table inet
// podexit-client. Output and forward drop everything the rules do not allow. The
// table has no input chain, so the lock never blocks what reaches the pod.
func RenderClient(s ClientSpec) (Ruleset, error) {
	pod := s.PodInterface
	if pod == "" {
		pod = DefaultPodInterface
	}
	var errs []error
	if !validIfName(pod) {
		errs = append(errs, fmt.Errorf("pod interface %q is not a valid interface name", pod))
	}
	if s.ControlPort == 0 {
		errs = append(errs, errors.New("control port is missing"))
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
	ports := []entry{{key: []val{vPort(s.ControlPort)}}}
	for _, p := range s.TunnelPorts {
		ports = append(ports, entry{key: []val{vPort(p)}})
	}
	gws := map[addr.Family][]entry{}
	for _, a := range s.GatewayIPs {
		if !a.IsValid() {
			return Ruleset{}, errors.New("invalid gateway IP")
		}
		f := addr.FamilyOf(a)
		gws[f] = append(gws[f], entry{key: []val{vAddr(a)}})
	}
	for _, b := range []struct {
		name string
		key  KeyType
		es   []entry
	}{
		{clientTunnels, TypeIfName, tunnels},
		{clientPorts, TypePort, ports},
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
	// Neighbour and router discovery and everything link-local, so the pod
	// network keeps working without a cluster CIDR for them.
	out.Rules = append(out.Rules,
		rule(Is(OIfName, pod), Is(ICMP6Type, "nd-router-solicit", "nd-neighbor-solicit", "nd-neighbor-advert"), Accept),
		rule(Is(OIfName, pod), Is(IP6Daddr, "fe80::/10"), Accept),
	)
	for _, f := range addr.Families {
		if !has(clientGateways + famDigit(f)) {
			continue
		}
		gw := In(clientGateways+famDigit(f), daddr(f))
		out.Rules = append(out.Rules, rule(Is(OIfName, pod), gw, In(clientPorts, UDPDport), Accept))
		if len(s.TunnelProtocols) > 0 {
			protos := make([]string, len(s.TunnelProtocols))
			for i, p := range s.TunnelProtocols {
				protos[i] = strconv.Itoa(int(p))
			}
			out.Rules = append(out.Rules, rule(Is(OIfName, pod), gw, Is(L4Proto, protos...), Accept))
		}
	}
	rs.Chains = []Chain{out, {Name: "forward", Type: "filter", Hook: "forward", Policy: "drop"}}
	return rs, nil
}
