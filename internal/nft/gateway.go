// SPDX-License-Identifier: GPL-3.0-only

package nft

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// Peer groups are numbered in the high 16 bits of the packet mark, so a group mark
// never equals the marks other software keeps in the low 16 bits (fwmark 51820 of
// WireGuard, 0x4000 of kube-proxy). The rules clear the high bits again before a
// packet leaves the forward chain. A gateway has at most maxPeerGroups groups.
const (
	groupMarkShift = 16
	groupMarkMask  = uint32(0xffff) << groupMarkShift
	maxPeerGroups  = 1<<16 - 1
)

// Set names of the gateway table.
const (
	setTunnelIfs   = "tunnel_ifs"
	setTunnelSrc   = "tunnel_src" // + family digit: iifname . saddr pairs of the L3 drivers
	setPeers       = "peers"
	setTunnelPorts = "tunnel_ports"
	setVXLANSrc    = "vxlan_src"  // + family digit: outer saddr . inner saddr pairs
	setLocal       = "local"      // + family digit
	setPeerAllow   = "peer_allow" // + family digit: mark . daddr
	setPeerPairs   = "peer_pairs" // + family digit: saddr . daddr
	setPeerGroup   = "peer_"      // + scope + family digit: saddr -> mark
)

const (
	// setConnections is the set of the limit table, + family digit: saddr with the
	// count of its connections.
	setConnections = "connections"
	// limitPriority is behind the filter chains of the gateway table. What those drop
	// never arrives, so only the sources they verified are counted.
	limitPriority = 10
)

// Raw payload fields of a vxlan frame, counted in bits from the start of the UDP
// header: 8 bytes UDP, 8 bytes VXLAN, 14 bytes inner Ethernet. The inner frame
// has no VLAN tag, so the fields sit at fixed offsets.
var (
	vxlanEtherType = Payload(224, 16)
	vxlanInnerSrc4 = Payload(336, 32)
	vxlanInnerSrc6 = Payload(304, 128)
)

// Ports of the control and DNS traffic and the ICMP types the gateway accepts.
const (
	dnsPort         = 53
	icmpEssentials  = "echo-request, destination-unreachable, time-exceeded, parameter-problem"
	icmp6Essentials = "destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert"
)

func saddr(f addr.Family) Field {
	if f == addr.IPv6 {
		return IP6Saddr
	}
	return IPSaddr
}

func daddr(f addr.Family) Field {
	if f == addr.IPv6 {
		return IP6Daddr
	}
	return IPDaddr
}

func keyType(f addr.Family) KeyType {
	if f == addr.IPv6 {
		return TypeIPv6
	}
	return TypeIPv4
}

func famDigit(f addr.Family) string {
	if f == addr.IPv6 {
		return "6"
	}
	return "4"
}

func nfproto(f addr.Family) string {
	if f == addr.IPv6 {
		return "ipv6"
	}
	return "ipv4"
}

func rule(s ...Stmt) Rule { return Rule{Stmts: s} }

func validIfName(n string) bool {
	return n != "" && len(n) < 16 && !strings.ContainsAny(n, "/ \t\n\"*") && n != "." && n != ".."
}

// gateway collects what the chains and sets are built from.
type gateway struct {
	s     GatewaySpec
	pod   string
	exit  string
	vpn   bool
	l3    bool
	sets  []Set
	local map[addr.Family]bool
}

// RenderGateway turns a spec into the rule set of table inet podexit. It is pure
// and fails on a spec that cannot be rendered.
func RenderGateway(s GatewaySpec) (Ruleset, error) {
	g := &gateway{s: s, pod: s.PodInterface, exit: s.ExitInterface, local: map[addr.Family]bool{}}
	if g.pod == "" {
		g.pod = DefaultPodInterface
	}
	if err := g.check(); err != nil {
		return Ruleset{}, err
	}
	g.vpn = s.Exit == config.ExitVPN
	if !g.vpn {
		g.exit = g.pod
	}
	g.l3 = s.Driver != tunnel.VXLAN
	if err := g.buildSets(); err != nil {
		return Ruleset{}, err
	}
	rs := Ruleset{Name: GatewayTable, Sets: g.sets}
	if g.vpn && s.ReplyMark != 0 {
		rs.Chains = append(rs.Chains, replyChains(g.pod, s.ReplyMark)...)
	}
	for _, c := range []Chain{g.prerouting(), g.forward(), g.input(), g.output(), g.postrouting()} {
		if len(c.Rules) > 0 || c.Policy != "" {
			rs.Chains = append(rs.Chains, c)
		}
	}
	return rs, nil
}

// renderGatewayLimit is the rule set of table inet podexit-limit, for a spec with
// a connection limit. It holds the first packet of every connection from the
// tunnel against the limit of its source, later packets are never counted or
// dropped.
func renderGatewayLimit(s GatewaySpec) Ruleset {
	rs := Ruleset{Name: GatewayLimitTable, Keep: true}
	var rules []Rule
	for _, p := range s.TunnelPrefixes {
		f := addr.FamilyOf(p.Addr())
		set := setConnections + famDigit(f)
		rs.Sets = append(rs.Sets, Set{Name: set, Key: []KeyType{keyType(f)}, Dynamic: true})
		rules = append(rules, rule(Is(saddr(f), p.String()),
			CTMatch{Key: "state", Flags: []string{"new"}}, CTMatch{Key: "status", Flags: []string{"confirmed"}, Not: true},
			ConnLimit{Set: set, Field: saddr(f), Over: s.ConnectionLimit}, Drop))
	}
	for _, hook := range []string{"forward", "input"} {
		rs.Chains = append(rs.Chains, Chain{Name: hook, Type: "filter", Hook: hook, Priority: limitPriority, Policy: "accept", Rules: rules})
	}
	return rs
}

func (g *gateway) check() error {
	s := g.s
	var errs []error
	switch s.Exit {
	case config.ExitVPN:
		if !validIfName(s.ExitInterface) {
			errs = append(errs, fmt.Errorf("exit interface %q is not a valid interface name", s.ExitInterface))
		}
	case config.ExitDirect:
		if s.ExitInterface != "" || len(s.Forwards) > 0 {
			errs = append(errs, errors.New("exit interface and forwards need exit mode vpn"))
		}
	default:
		errs = append(errs, fmt.Errorf("invalid exit mode %q", s.Exit))
	}
	if !validIfName(g.pod) {
		errs = append(errs, fmt.Errorf("pod interface %q is not a valid interface name", g.pod))
	}
	if !tunnel.IsName(s.Driver) {
		errs = append(errs, fmt.Errorf("unknown tunnel driver %q", s.Driver))
	}
	if s.OuterFamily != addr.IPv4 && s.OuterFamily != addr.IPv6 {
		errs = append(errs, errors.New("invalid outer family"))
	}
	if s.Driver == tunnel.VXLAN && !validIfName(s.VXLANDevice) {
		errs = append(errs, fmt.Errorf("vxlan device %q is not a valid interface name", s.VXLANDevice))
	}
	if s.Driver != tunnel.IPIP && len(s.TunnelPorts) == 0 {
		errs = append(errs, fmt.Errorf("tunnel driver %s needs ports", s.Driver))
	}
	for _, p := range s.TunnelPorts {
		if p.Proto != "udp" || p.Number == 0 {
			errs = append(errs, fmt.Errorf("invalid tunnel port %s/%d", p.Proto, p.Number))
		}
	}
	if s.ControlPort == 0 {
		errs = append(errs, errors.New("control port is missing"))
	}
	switch s.NAT {
	case config.NATMasquerade, config.NATNone:
	case config.NATSNAT:
		if !s.SNATIPv4.IsValid() && !s.SNATIPv6.IsValid() {
			errs = append(errs, errors.New("nat snat needs an address"))
		}
	default:
		errs = append(errs, fmt.Errorf("invalid nat mode %q", s.NAT))
	}
	for _, p := range s.Peers {
		if !p.PodIP.IsValid() || addr.FamilyOf(p.PodIP) != s.OuterFamily {
			errs = append(errs, fmt.Errorf("peer pod IP %s is not of the outer family", p.PodIP))
		}
		if s.Driver == tunnel.VXLAN {
			continue
		}
		if p.IPv4.IsValid() && !validIfName(p.Device4) || p.IPv6.IsValid() && !validIfName(p.Device6) {
			errs = append(errs, fmt.Errorf("peer %s has no valid device for its tunnel address", p.PodIP))
		}
	}
	for _, f := range s.Forwards {
		if f.Proto != "tcp" && f.Proto != "udp" || f.Port == 0 || !f.Target.IsValid() || addr.FamilyOf(f.Target) != f.Family {
			errs = append(errs, fmt.Errorf("invalid forward %s/%d to %s", f.Proto, f.Port, f.Target))
		}
	}
	return errors.Join(errs...)
}

// buildSets fills g.sets in a fixed order.
func (g *gateway) buildSets() error {
	s := g.s
	add := func(set Set, err error) error {
		if err == nil {
			g.sets = append(g.sets, set)
		}
		return err
	}
	var ifs []entry
	if !g.l3 {
		ifs = append(ifs, entry{key: []val{vIf(s.VXLANDevice)}})
	}
	pairs := map[addr.Family][]entry{}
	vx := map[addr.Family][]entry{}
	var peers []entry
	for _, p := range s.Peers {
		peers = append(peers, entry{key: []val{vAddr(p.PodIP)}})
		for _, f := range addr.Families {
			t, dev := p.IPv4, p.Device4
			if f == addr.IPv6 {
				t, dev = p.IPv6, p.Device6
			}
			if !t.IsValid() {
				continue
			}
			if g.l3 {
				ifs = append(ifs, entry{key: []val{vIf(dev)}})
				pairs[f] = append(pairs[f], entry{key: []val{vIf(dev), vAddr(t)}})
			} else {
				vx[f] = append(vx[f], entry{key: []val{vAddr(p.PodIP), vAddr(t)}})
			}
		}
	}
	outer := keyType(s.OuterFamily)
	if err := add(buildSet(setTunnelIfs, []KeyType{TypeIfName}, "", ifs)); err != nil {
		return err
	}
	if g.l3 {
		for _, f := range addr.Families {
			if err := add(buildSet(setTunnelSrc+famDigit(f), []KeyType{TypeIfName, keyType(f)}, "", pairs[f])); err != nil {
				return err
			}
		}
	} else {
		for _, f := range addr.Families {
			if err := add(buildSet(setVXLANSrc+famDigit(f), []KeyType{outer, keyType(f)}, "", vx[f])); err != nil {
				return err
			}
		}
	}
	if err := add(buildSet(setPeers, []KeyType{outer}, "", peers)); err != nil {
		return err
	}
	if g.usesPorts() {
		var ports []entry
		for _, p := range s.TunnelPorts {
			ports = append(ports, entry{key: []val{vPort(p.Number)}})
		}
		if err := add(buildSet(setTunnelPorts, []KeyType{TypePort}, "", ports)); err != nil {
			return err
		}
	}
	for _, f := range addr.Families {
		var ps []netip.Prefix
		for _, p := range s.LocalCIDRs {
			if addr.FamilyOf(p.Addr()) == f {
				ps = append(ps, p)
			}
		}
		if len(ps) > 0 {
			g.sets = append(g.sets, intervalSet(setLocal+famDigit(f), keyType(f), ps))
			g.local[f] = true
		}
	}
	return g.peerSets(add)
}

// usesPorts reports whether the driver is matched by UDP ports from the peers.
func (g *gateway) usesPorts() bool { return g.s.Driver == tunnel.FOU || g.s.Driver == tunnel.GUE }

// scopes are the group scopes in rule order.
var scopes = []annot.Scope{annot.ScopeWorkload, annot.ScopeNamespace, annot.ScopeCluster}

// groupMarks numbers the groups from 1 in the order of scope and name, so the
// marks do not depend on the order the caller lists the groups in.
func (g *gateway) groupMarks() ([]PeerGroup, error) {
	groups := append([]PeerGroup(nil), g.s.PeerTraffic.Groups...)
	if len(groups) > maxPeerGroups {
		return nil, fmt.Errorf("%d peer groups, at most %d fit into the mark", len(groups), maxPeerGroups)
	}
	rank := func(sc annot.Scope) int {
		for i, s := range scopes {
			if s == sc {
				return i
			}
		}
		return -1
	}
	for _, gr := range groups {
		if rank(gr.Scope) < 0 {
			return nil, fmt.Errorf("peer group %q has the invalid scope %q", gr.Name, gr.Scope)
		}
	}
	sort.SliceStable(groups, func(i, j int) bool {
		if ri, rj := rank(groups[i].Scope), rank(groups[j].Scope); ri != rj {
			return ri < rj
		}
		return groups[i].Name < groups[j].Name
	})
	return groups, nil
}

func (g *gateway) peerSets(add func(Set, error) error) error {
	groups, err := g.groupMarks()
	if err != nil {
		return err
	}
	for _, f := range addr.Families {
		maps := map[annot.Scope][]entry{}
		var allow, explicit []entry
		for i, gr := range groups {
			mark := vMark(uint32(i+1) << groupMarkShift)
			for _, m := range gr.Members {
				if addr.FamilyOf(m) == f {
					maps[gr.Scope] = append(maps[gr.Scope], entry{key: []val{vAddr(m)}, data: &mark})
				}
			}
			for _, r := range gr.Receivers {
				if addr.FamilyOf(r) == f {
					allow = append(allow, entry{key: []val{mark, vAddr(r)}})
				}
			}
		}
		for _, p := range g.s.PeerTraffic.Pairs {
			if addr.FamilyOf(p.From) == f && addr.FamilyOf(p.To) == f {
				explicit = append(explicit, entry{key: []val{vAddr(p.From), vAddr(p.To)}})
			}
		}
		for _, sc := range scopes {
			if len(maps[sc]) == 0 {
				continue
			}
			if err := add(buildSet(setPeerGroup+string(sc)+famDigit(f), []KeyType{keyType(f)}, TypeMark, maps[sc])); err != nil {
				return err
			}
		}
		if len(allow) > 0 {
			if err := add(buildSet(setPeerAllow+famDigit(f), []KeyType{TypeMark, keyType(f)}, "", allow)); err != nil {
				return err
			}
		}
		if len(explicit) > 0 {
			if err := add(buildSet(setPeerPairs+famDigit(f), []KeyType{keyType(f), keyType(f)}, "", explicit)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *gateway) hasSet(name string) bool {
	for _, s := range g.sets {
		if s.Name == name {
			return true
		}
	}
	return false
}

var (
	fromTunnel = In(setTunnelIfs, IIfName)
	toTunnel   = In(setTunnelIfs, OIfName)
)

func (g *gateway) prerouting() Chain {
	c := Chain{Name: "prerouting", Type: "nat", Hook: "prerouting", Priority: -100}
	if g.s.DNSPort != 0 {
		for _, a := range g.s.GatewayAddrs {
			f := addr.FamilyOf(a)
			for _, proto := range []Field{UDPDport, TCPDport} {
				c.Rules = append(c.Rules, rule(fromTunnel, Is(daddr(f), a.String()), Is(proto, strconv.Itoa(dnsPort)),
					DNAT{Family: f, Port: g.s.DNSPort}))
			}
		}
	}
	for _, fw := range g.s.Forwards {
		port := TCPDport
		if fw.Proto == "udp" {
			port = UDPDport
		}
		c.Rules = append(c.Rules, rule(Is(IIfName, g.exit), Is(NFProto, nfproto(fw.Family)),
			Is(port, strconv.Itoa(int(fw.Port))), DNAT{Family: fw.Family, Addr: fw.Target}))
	}
	return c
}

func (g *gateway) forward() Chain {
	c := Chain{Name: "forward", Type: "filter", Hook: "forward", Policy: "drop"}
	est := CTMatch{Key: "state", Flags: []string{"established", "related"}}
	c.Rules = append(c.Rules, rule(CTMatch{Key: "state", Flags: []string{"invalid"}}, Drop))
	if g.l3 {
		for _, f := range addr.Families {
			c.Rules = append(c.Rules, rule(fromTunnel, NotIn(setTunnelSrc+famDigit(f), IIfName, saddr(f)), Drop))
		}
	}
	if g.s.MSSClamp {
		c.Rules = append(c.Rules, rule(fromTunnel, ClampMSS{}), rule(toTunnel, ClampMSS{}))
	}
	c.Rules = append(c.Rules, rule(fromTunnel, toTunnel, est, Accept))
	c.Rules = append(c.Rules, g.peerRules()...)
	c.Rules = append(c.Rules, rule(fromTunnel, toTunnel, Drop))
	if !g.s.IPv6Available {
		c.Rules = append(c.Rules, rule(fromTunnel, Is(NFProto, "ipv6"), Reject{Family: addr.IPv6}))
	}
	// Only replies toward the clients are accepted by state. A flow that leaves the
	// tunnel is accepted by the exit and local rules below, so it cannot fall
	// through to another interface when the route of the exit disappears.
	c.Rules = append(c.Rules, rule(toTunnel, est, Accept))
	c.Rules = append(c.Rules, rule(fromTunnel, Is(OIfName, g.exit), Accept))
	if g.vpn {
		for _, f := range addr.Families {
			if g.local[f] {
				c.Rules = append(c.Rules, rule(fromTunnel, Is(OIfName, g.pod), In(setLocal+famDigit(f), daddr(f)), Accept))
			}
		}
		if len(g.s.Forwards) > 0 {
			c.Rules = append(c.Rules, rule(Is(IIfName, g.exit), toTunnel, CTMatch{Key: "status", Flags: []string{"dnat"}}, Accept))
		}
	}
	return c
}

// peerRules lets a source reach a destination if both are in a group of the same
// scope (source mark from the group map, then the mark and destination in the
// allow set) or the pair is listed. The mark is cleared before the accept, and by
// a rule after the group rules for a packet no group let through, so no group
// mark stays on a packet that another table or the tunnel route lookup sees.
func (g *gateway) peerRules() []Rule {
	var out []Rule
	for _, f := range addr.Families {
		grouped := false
		for _, sc := range scopes {
			m := setPeerGroup + string(sc) + famDigit(f)
			if g.hasSet(m) && g.hasSet(setPeerAllow+famDigit(f)) {
				out = append(out, rule(fromTunnel, toTunnel, SetMark{From: saddr(f), Map: m},
					In(setPeerAllow+famDigit(f), Mark, daddr(f)), ClearMark{Mask: groupMarkMask}, Accept))
				grouped = true
			}
		}
		if grouped {
			out = append(out, rule(fromTunnel, toTunnel, ClearMark{Mask: groupMarkMask}))
		}
		if p := setPeerPairs + famDigit(f); g.hasSet(p) {
			out = append(out, rule(fromTunnel, toTunnel, In(p, saddr(f), daddr(f)), Accept))
		}
	}
	return out
}

func (g *gateway) input() Chain {
	c := Chain{Name: "input", Type: "filter", Hook: "input", Policy: "drop"}
	c.Rules = append(c.Rules, rule(Is(IIfName, "lo"), Accept))
	// A pod must not borrow the address of another one to reach the DNS forwarder
	// or the control server. The vxlan driver has no device per peer: its inner
	// source is checked against the outer source on the pod interface.
	if g.l3 {
		for _, f := range addr.Families {
			c.Rules = append(c.Rules, rule(fromTunnel, NotIn(setTunnelSrc+famDigit(f), IIfName, saddr(f)), Drop))
		}
	}
	c.Rules = append(c.Rules,
		rule(CTMatch{Key: "state", Flags: []string{"invalid"}}, Drop),
		rule(CTMatch{Key: "state", Flags: []string{"established", "related"}}, Accept),
	)
	if g.vpn {
		c.Rules = append(c.Rules, rule(Is(IIfName, g.exit), Drop))
	}
	c.Rules = append(c.Rules,
		rule(Is(ICMPType, splitList(icmpEssentials)...), Accept),
		rule(Is(ICMP6Type, splitList(icmp6Essentials)...), Accept),
	)
	if g.s.HealthPort != 0 {
		c.Rules = append(c.Rules, rule(Is(IIfName, g.pod), Is(TCPDport, strconv.Itoa(int(g.s.HealthPort))), Accept))
	}
	// The config endpoint answers every source: the clients and the controller ask
	// it, and it names only the gateway pod addresses and a digest. The
	// NetworkPolicy narrows the sources.
	c.Rules = append(c.Rules,
		rule(Is(IIfName, g.pod), Is(TCPDport, strconv.Itoa(int(g.s.ControlPort))), Accept))
	c.Rules = append(c.Rules, g.tunnelInput()...)
	for _, f := range addr.Families {
		var gw []string
		for _, a := range g.s.GatewayAddrs {
			if addr.FamilyOf(a) == f {
				gw = append(gw, a.String())
			}
		}
		if len(gw) == 0 {
			continue
		}
		if g.s.DNSPort != 0 {
			dns := strconv.Itoa(int(g.s.DNSPort))
			c.Rules = append(c.Rules, rule(fromTunnel, Is(daddr(f), gw...), Is(TCPDport, dns), Accept))
			c.Rules = append(c.Rules, rule(fromTunnel, Is(daddr(f), gw...), Is(UDPDport, dns), Accept))
		}
	}
	return c
}

func splitList(s string) []string { return strings.Split(s, ", ") }

// tunnelInput accepts the tunnel packets of the peers on the pod interface.
func (g *gateway) tunnelInput() []Rule {
	of := g.s.OuterFamily
	from := Is(IIfName, g.pod)
	switch g.s.Driver {
	case tunnel.IPIP:
		return []Rule{rule(from, In(setPeers, saddr(of)), Is(L4Proto, "4", "41"), Accept)}
	case tunnel.VXLAN:
		port := strconv.Itoa(int(g.s.TunnelPorts[0].Number))
		return []Rule{
			rule(from, Is(UDPDport, port), Is(vxlanEtherType, "0x0800"),
				In(setVXLANSrc+"4", saddr(of), vxlanInnerSrc4), Accept),
			rule(from, Is(UDPDport, port), Is(vxlanEtherType, "0x86dd"),
				In(setVXLANSrc+"6", saddr(of), vxlanInnerSrc6), Accept),
			rule(from, Is(UDPDport, port), Drop),
		}
	case tunnel.GUE:
		// The GUE header names the protocol the kernel hands the payload to, after this
		// hook, so only IPv4 (4) and IPv6 (41) pass: version 0, no control message, no
		// optional fields.
		var rules []Rule
		for _, header := range []string{"0x0004", "0x0029"} {
			rules = append(rules, rule(from, In(setPeers, saddr(of)), In(setTunnelPorts, UDPDport), Is(Payload(64, 16), header), Accept))
		}
		return rules
	}
	return []Rule{rule(from, In(setPeers, saddr(of)), In(setTunnelPorts, UDPDport), Accept)}
}

func (g *gateway) output() Chain {
	c := Chain{Name: "output", Type: "filter", Hook: "output", Policy: "drop"}
	c.Rules = append(c.Rules,
		rule(Is(OIfName, "lo"), Accept),
		rule(CTMatch{Key: "state", Flags: []string{"established", "related"}}, Accept),
	)
	if g.vpn {
		// The gateway itself is not filtered. Its routes decide which traffic leaves
		// over the pod interface and which enters the VPN, and the NetworkPolicy of the
		// pod limits where it may go.
		c.Rules = append(c.Rules, rule(Is(OIfName, g.pod), Accept))
	}
	c.Rules = append(c.Rules, rule(Is(OIfName, g.exit), Accept), rule(toTunnel, Accept))
	return c
}

func (g *gateway) postrouting() Chain {
	c := Chain{Name: "postrouting", Type: "nat", Hook: "postrouting", Priority: 100}
	if g.s.NAT == config.NATNone {
		return c
	}
	for _, p := range g.s.TunnelPrefixes {
		f := addr.FamilyOf(p.Addr())
		r := []Stmt{Is(OIfName, g.exit), Is(saddr(f), p.String())}
		if !g.vpn && g.local[f] {
			r = append(r, NotIn(setLocal+famDigit(f), daddr(f)))
		}
		switch {
		case g.s.NAT == config.NATMasquerade:
			r = append(r, Masquerade{})
		case f == addr.IPv4 && g.s.SNATIPv4.IsValid():
			r = append(r, SNAT{Addr: g.s.SNATIPv4})
		case f == addr.IPv6 && g.s.SNATIPv6.IsValid():
			r = append(r, SNAT{Addr: g.s.SNATIPv6})
		default:
			continue
		}
		c.Rules = append(c.Rules, rule(r...))
	}
	return c
}
