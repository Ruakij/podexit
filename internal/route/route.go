// SPDX-License-Identifier: GPL-3.0-only

// Package route manages the routes and policy rules of the client and the
// gateway with vishvananda/netlink, through a netlink.Handle of one network
// namespace, so the integration tests run it against throwaway namespaces.
//
// Everything is a reconcile: the wanted routes are compared with the kernel
// state and only the difference is applied, so a rerun after a crash or on a
// pod netns that survived a container restart changes nothing. Routes the
// package adds carry the protocol ProtoPodexit. That marks them as its own, so a
// route of a removed local CIDR is deleted again and a route of anyone else is
// never touched, with one exception: the client deletes every unicast default
// route of both families, whoever added it.
package route

import (
	"net"
	"net/netip"
	"sort"

	"github.com/vishvananda/netlink"

	"github.com/Ruakij/podexit/internal/addr"
)

// ProtoPodexit is the route protocol of the routes this package adds. Values from
// 192 up are free for local use, and ip route shows the number.
const ProtoPodexit netlink.RouteProtocol = 201

// ReplyTable is the routing table of the client and the vpn gateway that holds the pod network routes
// for the answers to connections arriving on the pod interface.
const ReplyTable = 201

const (
	rtTableMain   = 254
	rtnUnicast    = 1
	rtnhFOnlink   = 0x4
	rtProtoKernel = 2
	rtScopeLink   = 253
	// The Linux values of AF_INET and AF_INET6, which netlink wants as the family.
	// They are spelled out because the library defines its own only on Linux.
	afInet  = 2
	afInet6 = 10
)

// nlFamily returns the netlink address family of f.
func nlFamily(f addr.Family) int {
	if f == addr.IPv6 {
		return afInet6
	}
	return afInet
}

// Route is a unicast route of the main table in the form the diff compares.
type Route struct {
	// Dst is the destination, 0.0.0.0/0 or ::/0 for a default route.
	Dst netip.Prefix
	// Gw is the next hop, the zero Addr for a route straight into the device.
	Gw netip.Addr
	// LinkIndex is the output device.
	LinkIndex int
	// MTU is the route MTU, 0 for the device MTU.
	MTU int
	// OnLink marks a next hop that is reachable on the device without a covering
	// route, as a tunnel next hop is.
	OnLink bool

	// raw is the kernel route a listed Route was built from, kept for the delete.
	raw *netlink.Route
	// owned is set for a listed route that carries ProtoPodexit.
	owned bool
	// connected is set for a listed route the kernel made for an address of the
	// device.
	connected bool
	// table is the table of a route that is not in the main table, zero for main.
	table int
}

func (r Route) isDefault() bool { return r.Dst.Bits() == 0 }

func (r Route) family() addr.Family { return addr.FamilyOf(r.Dst.Addr()) }

// same reports whether the routes send the same traffic the same way. It
// ignores the protocol and the metric.
func (r Route) same(o Route) bool {
	return r.Dst == o.Dst && r.Gw == o.Gw && r.LinkIndex == o.LinkIndex && r.MTU == o.MTU && r.OnLink == o.OnLink
}

// inTable returns a copy of the route for the table, without the listing state.
func (r Route) inTable(table int) Route {
	return Route{Dst: r.Dst, Gw: r.Gw, LinkIndex: r.LinkIndex, MTU: r.MTU, OnLink: r.OnLink, table: table}
}

// defaultPrefix returns the default route destination of family f.
func defaultPrefix(f addr.Family) netip.Prefix {
	if f == addr.IPv6 {
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
}

// fromNetlink converts a listed route. It reports false for routes this package
// never looks at: other types than unicast, and routes without an output device.
func fromNetlink(nr netlink.Route) (Route, bool) {
	return fromNetlinkIn(nr, rtTableMain)
}

// fromNetlinkIn is fromNetlink for a route of the given table.
func fromNetlinkIn(nr netlink.Route, table int) (Route, bool) {
	if nr.Type != rtnUnicast || nr.Table != table {
		return Route{}, false
	}
	raw := nr
	r := Route{LinkIndex: nr.LinkIndex, MTU: nr.MTU, OnLink: nr.Flags&rtnhFOnlink != 0, raw: &raw}
	if table != rtTableMain {
		r.table = table
	}
	gwIP := nr.Gw
	if nr.Dst == nil {
		// The library leaves the destination of a default route empty on some
		// paths, so the family comes from the next hop or the multipath entries.
		switch {
		case nr.Family == afInet6, len(nr.Gw) == net.IPv6len && nr.Gw.To4() == nil:
			r.Dst = defaultPrefix(addr.IPv6)
		default:
			r.Dst = defaultPrefix(addr.IPv4)
		}
	} else {
		ip, ok := netip.AddrFromSlice(nr.Dst.IP)
		if !ok {
			return Route{}, false
		}
		ones, _ := nr.Dst.Mask.Size()
		r.Dst = netip.PrefixFrom(ip.Unmap(), ones)
	}
	if len(nr.MultiPath) > 0 {
		// A multipath route has no single device or next hop. The first entry stands
		// for it, enough to delete it as a default route.
		r.LinkIndex = nr.MultiPath[0].LinkIndex
		gwIP = nr.MultiPath[0].Gw
	}
	if gw, ok := netip.AddrFromSlice(gwIP); ok {
		r.Gw = gw.Unmap()
	}
	r.owned = nr.Protocol == ProtoPodexit
	r.connected = nr.Protocol == rtProtoKernel && !r.Gw.IsValid()
	return r, true
}

// toNetlink converts a wanted route for RouteReplace.
func (r Route) toNetlink() *netlink.Route {
	nr := &netlink.Route{
		LinkIndex: r.LinkIndex,
		Dst:       &net.IPNet{IP: r.Dst.Addr().AsSlice(), Mask: net.CIDRMask(r.Dst.Bits(), r.Dst.Addr().BitLen())},
		MTU:       r.MTU,
		Protocol:  ProtoPodexit,
		Table:     rtTableMain,
	}
	if r.table != 0 {
		nr.Table = r.table
	}
	if r.Gw.IsValid() {
		nr.Gw = r.Gw.AsSlice()
	} else {
		nr.Scope = rtScopeLink
	}
	if r.OnLink {
		nr.Flags |= rtnhFOnlink
	}
	return nr
}

// diff compares the routes in scope with the wanted ones. del are the listed
// routes that are in scope and not wanted, add the wanted routes nothing listed
// provides. A listed route provides a wanted one when it sends the same traffic
// the same way, or when it is the connected route of the device for the same
// destination, which a route via a gateway could only replace for the worse.
func diff(existing, wanted []Route, inScope func(Route) bool) (del, add []Route) {
	for _, e := range existing {
		if !inScope(e) {
			continue
		}
		keep := false
		for _, w := range wanted {
			if e.same(w) {
				keep = true
				break
			}
		}
		if !keep {
			del = append(del, e)
		}
	}
	for _, w := range wanted {
		provided := false
		for _, e := range existing {
			if e.same(w) || (e.connected && e.Dst == w.Dst && e.LinkIndex == w.LinkIndex && w.MTU == 0) {
				provided = true
				break
			}
		}
		if !provided {
			add = append(add, w)
		}
	}
	return del, add
}

// findGateway returns the pod network next hop of family f on device link. It
// is the next hop of a default route on the device, else the one of a route on
// the device that has one, the routes of an earlier run included. Routes are
// scanned in destination order, so the result is stable.
func findGateway(routes []Route, link int, f addr.Family) netip.Addr {
	sorted := append([]Route(nil), routes...)
	sort.Slice(sorted, func(i, j int) bool {
		if a, b := sorted[i].Dst.Addr(), sorted[j].Dst.Addr(); a != b {
			return a.Less(b)
		}
		return sorted[i].Dst.Bits() < sorted[j].Dst.Bits()
	})
	for _, pass := range []func(Route) bool{Route.isDefault, func(Route) bool { return true }} {
		for _, r := range sorted {
			if r.LinkIndex == link && r.Gw.IsValid() && addr.FamilyOf(r.Gw) == f && r.family() == f && pass(r) {
				return r.Gw
			}
		}
	}
	return netip.Addr{}
}

// cidrRoutes returns the routes of the prefixes of family f via gw on the device.
func cidrRoutes(cidrs []netip.Prefix, f addr.Family, gw netip.Addr, link int) []Route {
	var out []Route
	seen := map[netip.Prefix]bool{}
	for _, c := range cidrs {
		c = c.Masked()
		if addr.FamilyOf(c.Addr()) != f || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, Route{Dst: c, Gw: gw, LinkIndex: link})
	}
	return out
}
