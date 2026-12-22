// SPDX-License-Identifier: GPL-3.0-only

package route

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/Ruakij/podexit/internal/addr"
)

// DefaultRulePriority is the priority of the suppress rule. It is below the
// 32765 that wg-quick style VPN clients use for their fwmark rule, so the main
// table is consulted first.
const DefaultRulePriority = 100

// ReplyRulePriority is the priority of the reply rule. It is above the suppress
// rule, so the answers of marked connections find their route before the main
// table is consulted without its default routes.
const ReplyRulePriority = DefaultRulePriority - 1

// Router changes routes and rules in one network namespace.
type Router struct {
	h *netlink.Handle
}

// New returns a router for the network namespace of the calling thread.
func New() (*Router, error) {
	h, err := netlink.NewHandle()
	if err != nil {
		return nil, err
	}
	return &Router{h: h}, nil
}

// NewAt returns a router for the network namespace ns.
func NewAt(ns netns.NsHandle) (*Router, error) {
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return nil, err
	}
	return &Router{h: h}, nil
}

// Close releases the netlink sockets.
func (r *Router) Close() { r.h.Close() }

// ConfineClient makes the pod network device dev carry only the cluster CIDRs.
// It deletes every unicast default route of both families, whichever device it
// uses, and routes cidrs via the pod network gateway of each family. The gateway
// is the next hop of the default route of dev, found before that route is deleted,
// or the one of a route of an earlier run. It is idempotent.
//
// The routes of dev, the default route included, are copied into ReplyTable first,
// and a rule sends packets that carry replyMark there. The packets are the answers
// to connections that arrived on dev (kubelet probes, Services, Ingress), which
// otherwise would find no route back to a source outside the cluster CIDRs.
// A zero replyMark installs neither table nor rule.
//
// A family the pod network does not have (no address on dev) is skipped. A family
// that has an address but no gateway is an error, since its cluster traffic
// would have no way out.
func (r *Router) ConfineClient(dev string, cidrs []netip.Prefix, replyMark uint32) error {
	link, err := r.h.LinkByName(dev)
	if err != nil {
		return fmt.Errorf("find %s: %w", dev, err)
	}
	existing, err := r.list()
	if err != nil {
		return err
	}
	wanted, err := r.cidrWanted(link, existing, cidrs)
	if err != nil {
		return err
	}
	// The reply routes and the rule come first, so no answer is without a route
	// while the default routes go.
	if err := r.reconcileReply(link, existing, replyMark); err != nil {
		return err
	}
	// The next hop of the default route is read above, so deleting that route
	// takes nothing from the CIDR routes.
	delDefaults, _ := diff(existing, nil, Route.isDefault)
	delStale, add := diff(existing, wanted, func(e Route) bool { return e.owned && !e.isDefault() })
	return r.apply(append(delDefaults, delStale...), add)
}

// reconcileReply makes ReplyTable hold the routes of the device and the rule send
// the packets marked replyMark to it. The default route of a family comes from the
// main table, or from the table itself once the main one lost it.
func (r *Router) reconcileReply(link netlink.Link, existing []Route, replyMark uint32) error {
	idx := link.Attrs().Index
	replyExisting, err := r.listTable(ReplyTable)
	if err != nil {
		return err
	}
	var wanted []Route
	if replyMark != 0 {
		wanted = replyRoutes(existing, replyExisting, idx)
	}
	del, add := diff(replyExisting, wanted, func(Route) bool { return true })
	if err := r.apply(del, add); err != nil {
		return err
	}
	for _, f := range addr.Families {
		var err error
		if slices.ContainsFunc(wanted, func(w Route) bool { return w.family() == f }) {
			err = r.ensureReplyRule(f, replyMark)
		} else {
			err = r.removeReplyRule(f)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// replyRoutes returns the routes of ReplyTable: a copy of every route of the
// device in the main table that this package did not add, and the default routes
// a former run already copied for the families that lost theirs. A family that
// has no default route on the device in either place gets one via the pod network
// next hop that a route of the device still names. That is the case when a VPN
// client replaced the default route before the gateway started.
func replyRoutes(existing, replyExisting []Route, link int) []Route {
	var out []Route
	hasDefault := map[addr.Family]bool{}
	for _, e := range existing {
		if e.LinkIndex != link || e.owned {
			continue
		}
		out = append(out, e.inTable(ReplyTable))
		if e.isDefault() {
			hasDefault[e.family()] = true
		}
	}
	for _, e := range replyExisting {
		if e.isDefault() && e.LinkIndex == link && !hasDefault[e.family()] {
			out = append(out, e.inTable(ReplyTable))
			hasDefault[e.family()] = true
		}
	}
	for _, f := range addr.Families {
		if hasDefault[f] {
			continue
		}
		if gw := findGateway(existing, link, f); gw.IsValid() {
			out = append(out, Route{Dst: defaultPrefix(f), Gw: gw, LinkIndex: link, OnLink: true, table: ReplyTable})
		}
	}
	return out
}

// TunnelDefault is a default route into a tunnel device.
type TunnelDefault struct {
	// Dev is the tunnel device.
	Dev string
	// Family is the inner family of the route.
	Family addr.Family
	// Gw is the next hop inside the tunnel, the gateway tunnel address. The zero
	// Addr routes straight into the device, which suits point to point devices. A
	// next hop is always on-link.
	Gw netip.Addr
	// MTU is the route MTU, 0 for the device MTU.
	MTU int
}

// SetTunnelDefaults makes defs the only unicast default routes of the main table.
// A family without an entry has no default route afterwards, so its traffic hits
// the leak lock. It is idempotent.
func (r *Router) SetTunnelDefaults(defs []TunnelDefault) error {
	var wanted []Route
	for _, d := range defs {
		if d.Family != addr.IPv4 && d.Family != addr.IPv6 {
			return fmt.Errorf("default route into %s: invalid family %d", d.Dev, uint8(d.Family))
		}
		if d.Gw.IsValid() && addr.FamilyOf(d.Gw) != d.Family {
			return fmt.Errorf("default route into %s: next hop %s is not %s", d.Dev, d.Gw, d.Family)
		}
		link, err := r.h.LinkByName(d.Dev)
		if err != nil {
			return fmt.Errorf("find %s: %w", d.Dev, err)
		}
		wanted = append(wanted, Route{
			Dst:       defaultPrefix(d.Family),
			Gw:        d.Gw,
			LinkIndex: link.Attrs().Index,
			MTU:       d.MTU,
			OnLink:    d.Gw.IsValid(),
		})
	}
	existing, err := r.list()
	if err != nil {
		return err
	}
	del, add := diff(existing, wanted, Route.isDefault)
	return r.apply(del, add)
}

// GatewayConfig is the wanted routing state of the gateway.
type GatewayConfig struct {
	// Device is the pod network device, eth0.
	Device string
	// LocalCIDRs are routed via the pod network gateway of Device, so they never
	// enter the VPN.
	LocalCIDRs []netip.Prefix
	// EgressCIDRs are routed like LocalCIDRs. They are what the gateway itself needs
	// over the pod network, the API server and the cluster DNS.
	EgressCIDRs []netip.Prefix
	// Suppress installs the policy rule that consults the main table first and
	// ignores its default routes (ip rule add lookup main suppress_prefixlength 0),
	// so the routes of the local CIDRs win and everything else falls through to
	// the table of the VPN client. It is for the vpn exit, a direct exit needs no
	// rule. Without Suppress the rule is removed again.
	Suppress bool
	// Families lists the families the rule is installed for, both when empty.
	Families []addr.Family
	// RulePriority is the priority of the rule, DefaultRulePriority when 0.
	RulePriority int
	// ReplyMark is the packet mark bit that sends the answers of connections arriving
	// on Device to the routes of Device in ReplyTable, ahead of the VPN. Zero installs
	// neither table nor rule.
	ReplyMark uint32
}

// ReconcileGateway makes the routes of the local CIDRs and the policy rule match
// cfg. The pod network gateway comes from the default route of the device or from
// any other route of the device that has a next hop, such as one of an earlier run
// or one a VPN client added. It is idempotent.
func (r *Router) ReconcileGateway(cfg GatewayConfig) error {
	link, err := r.h.LinkByName(cfg.Device)
	if err != nil {
		return fmt.Errorf("find %s: %w", cfg.Device, err)
	}
	existing, err := r.list()
	if err != nil {
		return err
	}
	cidrs := slices.Clone(cfg.LocalCIDRs)
	for _, p := range cfg.EgressCIDRs {
		if !slices.Contains(cidrs, p) {
			cidrs = append(cidrs, p)
		}
	}
	wanted, err := r.cidrWanted(link, existing, cidrs)
	if err != nil {
		return err
	}
	// The reply routes and the rule come first, so no answer is without a route
	// while the routes of the pod network change.
	if err := r.reconcileReply(link, existing, cfg.ReplyMark); err != nil {
		return err
	}
	del, add := diff(existing, wanted, func(e Route) bool { return e.owned && !e.isDefault() })
	if err := r.apply(del, add); err != nil {
		return err
	}
	prio := cfg.RulePriority
	if prio == 0 {
		prio = DefaultRulePriority
	}
	families := cfg.Families
	if len(families) == 0 {
		families = addr.Families
	}
	for _, f := range families {
		var err error
		if cfg.Suppress {
			err = r.ensureSuppressRule(f, prio)
		} else {
			err = r.removeSuppressRule(f, prio)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// CheckRoutesVia returns an error unless the kernel routes traffic to ip out of
// device dev, with the rules and routes as they are now. The gateway uses it for
// the API server address, which a Cilium socket load balancer may rewrite into a
// range that would otherwise follow the VPN.
func (r *Router) CheckRoutesVia(dev string, ip netip.Addr) error {
	link, err := r.h.LinkByName(dev)
	if err != nil {
		return fmt.Errorf("find %s: %w", dev, err)
	}
	routes, err := r.h.RouteGet(ip.AsSlice())
	if err != nil {
		return fmt.Errorf("route lookup for %s: %w", ip, err)
	}
	for _, rt := range routes {
		if rt.LinkIndex == link.Attrs().Index {
			return nil
		}
	}
	var via string
	if len(routes) > 0 {
		if l, err := r.h.LinkByIndex(routes[0].LinkIndex); err == nil {
			via = l.Attrs().Name
		}
	}
	return fmt.Errorf("%s routes via %q, not %s, so it is missing from the local CIDRs", ip, via, dev)
}

// list returns the unicast routes of the main table of both families. A dump
// that the kernel interrupted is read again, a persistent interruption is an
// error.
func (r *Router) list() ([]Route, error) { return r.listTable(rtTableMain) }

// listTable is list for the given table.
func (r *Router) listTable(table int) ([]Route, error) {
	var out []Route
	for _, f := range addr.Families {
		var raw []netlink.Route
		var err error
		for range 3 {
			raw, err = r.h.RouteListFiltered(nlFamily(f), &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
			if !dumpInterrupted(err) {
				break
			}
		}
		if err != nil {
			if f == addr.IPv6 && errors.Is(err, syscall.EAFNOSUPPORT) {
				continue
			}
			return nil, fmt.Errorf("list %s routes: %w", f, err)
		}
		for _, nr := range raw {
			if rt, ok := fromNetlinkIn(nr, table); ok {
				out = append(out, rt)
			}
		}
	}
	return out, nil
}

// cidrWanted builds the CIDR routes of every family from the pod network gateway
// of that family.
func (r *Router) cidrWanted(link netlink.Link, existing []Route, cidrs []netip.Prefix) ([]Route, error) {
	idx := link.Attrs().Index
	var wanted []Route
	for _, f := range addr.Families {
		if len(cidrRoutes(cidrs, f, netip.Addr{}, idx)) == 0 {
			continue
		}
		gw := findGateway(existing, idx, f)
		if !gw.IsValid() {
			// A CIDR that equals the connected prefix adds no route with a next
			// hop, so only the copied default route still names it.
			reply, err := r.listTable(ReplyTable)
			if err != nil {
				return nil, err
			}
			gw = findGateway(reply, idx, f)
		}
		if !gw.IsValid() {
			has, err := r.hasAddr(link, f)
			if err != nil {
				return nil, err
			}
			if !has {
				continue
			}
			return nil, fmt.Errorf("no %s gateway found on %s, it has no default route and no route with a next hop", f, link.Attrs().Name)
		}
		wanted = append(wanted, cidrRoutes(cidrs, f, gw, idx)...)
	}
	return wanted, nil
}

func (r *Router) hasAddr(link netlink.Link, f addr.Family) (bool, error) {
	addrs, err := r.h.AddrList(link, nlFamily(f))
	if err != nil {
		return false, fmt.Errorf("list %s addresses of %s: %w", f, link.Attrs().Name, err)
	}
	// The kernel adds a link-local address on its own, so it says nothing about
	// whether the pod has the family.
	for _, a := range addrs {
		if a.IP != nil && !a.IP.IsLinkLocalUnicast() {
			return true, nil
		}
	}
	return false, nil
}

// apply deletes first and adds second, so a route that changes its next hop
// never leaves the old one behind. A route that is already gone is not an error.
func (r *Router) apply(del, add []Route) error {
	var errs []error
	for _, d := range del {
		if err := r.h.RouteDel(d.raw); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.ENOENT) {
			errs = append(errs, fmt.Errorf("delete route %s: %w", d.raw, err))
		}
	}
	for _, a := range add {
		if err := r.h.RouteReplace(a.toNetlink()); err != nil {
			errs = append(errs, fmt.Errorf("add route %s via %s dev %d: %w", a.Dst, a.Gw, a.LinkIndex, err))
		}
	}
	return errors.Join(errs...)
}

func (r *Router) ensureSuppressRule(f addr.Family, prio int) error {
	nlf := nlFamily(f)
	rules, err := r.h.RuleList(nlf)
	if err != nil {
		return fmt.Errorf("list %s rules: %w", f, err)
	}
	for _, ru := range rules {
		if isSuppressRule(ru, prio) {
			return nil
		}
	}
	rule := netlink.NewRule()
	rule.Family = nlf
	rule.Priority = prio
	rule.Table = rtTableMain
	rule.SuppressPrefixlen = 0
	if err := r.h.RuleAdd(rule); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("add %s suppress rule: %w", f, err)
	}
	return nil
}

// removeSuppressRule deletes every rule ensureSuppressRule could have added, so a
// gateway that no longer wants the rule does not leave one of an earlier run.
func (r *Router) removeSuppressRule(f addr.Family, prio int) error {
	rules, err := r.h.RuleList(nlFamily(f))
	if err != nil {
		return fmt.Errorf("list %s rules: %w", f, err)
	}
	for _, ru := range rules {
		if !isSuppressRule(ru, prio) {
			continue
		}
		if err := r.h.RuleDel(&ru); err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("delete %s suppress rule: %w", f, err)
		}
	}
	return nil
}

// isSuppressRule matches the rule ensureSuppressRule adds and nothing with a
// selector.
func isSuppressRule(ru netlink.Rule, prio int) bool {
	return ru.Priority == prio && ru.Table == rtTableMain && ru.SuppressPrefixlen == 0 && !ru.Invert &&
		ru.Mark == 0 && ru.Src == nil && ru.Dst == nil && ru.IifName == "" && ru.OifName == ""
}

// ensureReplyRule adds the rule that looks up ReplyTable for packets that carry
// the mark.
func (r *Router) ensureReplyRule(f addr.Family, mark uint32) error {
	nlf := nlFamily(f)
	rules, err := r.h.RuleList(nlf)
	if err != nil {
		return fmt.Errorf("list %s rules: %w", f, err)
	}
	for _, ru := range rules {
		if isReplyRule(ru, mark) {
			return nil
		}
	}
	rule := netlink.NewRule()
	rule.Family = nlf
	rule.Priority = ReplyRulePriority
	rule.Table = ReplyTable
	rule.Mark = mark
	rule.Mask = &mark
	if err := r.h.RuleAdd(rule); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("add %s reply rule: %w", f, err)
	}
	return nil
}

// removeReplyRule deletes every reply rule of the family, whatever its mark. A
// family the kernel does not have has none.
func (r *Router) removeReplyRule(f addr.Family) error {
	rules, err := r.h.RuleList(nlFamily(f))
	if err != nil {
		if errors.Is(err, syscall.EAFNOSUPPORT) {
			return nil
		}
		return fmt.Errorf("list %s rules: %w", f, err)
	}
	for _, ru := range rules {
		if !isReplyRule(ru, ru.Mark) || ru.Mark == 0 {
			continue
		}
		if err := r.h.RuleDel(&ru); err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("delete %s reply rule: %w", f, err)
		}
	}
	return nil
}

// isReplyRule matches the rule ensureReplyRule adds and nothing with another
// selector.
func isReplyRule(ru netlink.Rule, mark uint32) bool {
	return ru.Priority == ReplyRulePriority && ru.Table == ReplyTable && ru.Mark == mark && ru.Mask != nil &&
		*ru.Mask == mark && !ru.Invert && ru.Src == nil && ru.Dst == nil && ru.IifName == "" && ru.OifName == ""
}
