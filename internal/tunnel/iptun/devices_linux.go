// SPDX-License-Identifier: GPL-3.0-only

package iptun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/tunnel"
)

// link builds the netlink description of a device of plan pl.
func (pl plan) link(name string, mtu int, local, remote netip.Addr) netlink.Link {
	attrs := netlink.LinkAttrs{Name: name, MTU: mtu}
	switch pl.typ {
	case "ipip":
		return &netlink.Iptun{
			LinkAttrs: attrs, Local: local.AsSlice(), Remote: remote.AsSlice(),
			// PMtuDisc sets DF on the outer packet, so a too small overhead shows up as
			// a drop and not as silent fragmentation.
			PMtuDisc: 1, Proto: unix.IPPROTO_IPIP,
			EncapType: pl.encap, EncapDport: pl.dport,
		}
	case "sit":
		return &netlink.Sittun{
			LinkAttrs: attrs, Local: local.AsSlice(), Remote: remote.AsSlice(),
			PMtuDisc: 1, EncapType: pl.encap, EncapDport: pl.dport,
		}
	default:
		return &netlink.Ip6tnl{
			LinkAttrs: attrs, Local: local.AsSlice(), Remote: remote.AsSlice(),
			Proto: pl.proto, Flags: ip6tnlIgnoreEncapLimit,
			EncapType: pl.encap, EncapDport: pl.dport,
		}
	}
}

// remoteOf returns the remote endpoint of a tunnel device.
func remoteOf(l netlink.Link) netip.Addr {
	var ip net.IP
	switch t := l.(type) {
	case *netlink.Iptun:
		ip = t.Remote
	case *netlink.Sittun:
		ip = t.Remote
	case *netlink.Ip6tnl:
		ip = t.Remote
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}
	}
	return a.Unmap()
}

// matches reports whether the existing device l has the endpoints, encapsulation
// and protocol of pl. The MTU is compared separately, as it can change in place.
func (pl plan) matches(l netlink.Link, local, remote netip.Addr) bool {
	same := func(ip net.IP, a netip.Addr) bool { return ip.Equal(net.IP(a.AsSlice())) }
	switch t := l.(type) {
	case *netlink.Iptun:
		return pl.typ == "ipip" && !t.FlowBased && same(t.Local, local) && same(t.Remote, remote) &&
			t.EncapType == pl.encap && t.EncapDport == pl.dport
	case *netlink.Sittun:
		return pl.typ == "sit" && same(t.Local, local) && same(t.Remote, remote) &&
			t.EncapType == pl.encap && t.EncapDport == pl.dport
	case *netlink.Ip6tnl:
		return pl.typ == "ip6tnl" && !t.FlowBased && same(t.Local, local) && same(t.Remote, remote) &&
			t.Proto == pl.proto && t.EncapType == pl.encap && t.EncapDport == pl.dport
	}
	return false
}

// ensureDevice makes the device name exist as pl describes it and be up. It adopts
// a device that matches and replaces one that does not.
func (d *Driver) ensureDevice(h *netlink.Handle, name string, pl plan, local, remote netip.Addr) (netlink.Link, error) {
	existing, err := h.LinkByName(name)
	switch {
	case err == nil:
		if pl.matches(existing, local, remote) {
			if err := d.settle(h, existing); err != nil {
				return nil, err
			}
			return existing, nil
		}
		if err := h.LinkDel(existing); err != nil {
			return nil, fmt.Errorf("replace device %s: %w", name, err)
		}
	case !errors.As(err, &netlink.LinkNotFoundError{}):
		return nil, fmt.Errorf("find device %s: %w", name, err)
	}
	if err := h.LinkAdd(pl.link(name, d.mtu, local, remote)); err != nil {
		return nil, fmt.Errorf("create device %s (%s to %s): %w", name, pl.typ, remote, err)
	}
	l, err := h.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("find device %s: %w", name, err)
	}
	if err := d.settle(h, l); err != nil {
		return nil, err
	}
	return l, nil
}

// settle sets MTU and state of an adopted or new device.
func (d *Driver) settle(h *netlink.Handle, l netlink.Link) error {
	if d.mtu > 0 && l.Attrs().MTU != d.mtu {
		if err := h.LinkSetMTU(l, d.mtu); err != nil {
			return fmt.Errorf("set MTU %d on %s: %w", d.mtu, l.Attrs().Name, err)
		}
	}
	if err := h.LinkSetUp(l); err != nil {
		return fmt.Errorf("set %s up: %w", l.Attrs().Name, err)
	}
	return nil
}

// deleteLink removes the device name. A missing device is fine.
func deleteLink(h *netlink.Handle, name string) error {
	l, err := h.LinkByName(name)
	if err != nil {
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			return nil
		}
		return fmt.Errorf("find device %s: %w", name, err)
	}
	if err := h.LinkDel(l); err != nil {
		return fmt.Errorf("delete device %s: %w", name, err)
	}
	return nil
}

// hostRoutes returns the destinations of the host routes (/32 and /128) into l.
func hostRoutes(h *netlink.Handle, l netlink.Link) ([]netip.Addr, error) {
	routes, err := h.RouteList(l, netlink.FAMILY_ALL)
	if err != nil {
		return nil, fmt.Errorf("list routes of %s: %w", l.Attrs().Name, err)
	}
	var out []netip.Addr
	for _, r := range routes {
		if r.Dst == nil || r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		a, ok := netip.AddrFromSlice(r.Dst.IP)
		if !ok || ones != bits {
			continue
		}
		a = a.Unmap()
		if a.IsLinkLocalUnicast() || a.IsMulticast() {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

// syncRoutes makes the host routes into l exactly the addresses in want.
func syncRoutes(h *netlink.Handle, l netlink.Link, want []netip.Addr) error {
	have, err := hostRoutes(h, l)
	if err != nil {
		return err
	}
	wanted := map[netip.Addr]bool{}
	for _, a := range want {
		wanted[a] = true
		r := &netlink.Route{LinkIndex: l.Attrs().Index, Dst: hostNet(a), Scope: netlink.SCOPE_LINK}
		if err := h.RouteReplace(r); err != nil {
			return fmt.Errorf("route %s into %s: %w", a, l.Attrs().Name, err)
		}
	}
	for _, a := range have {
		if wanted[a] {
			continue
		}
		r := &netlink.Route{LinkIndex: l.Attrs().Index, Dst: hostNet(a), Scope: netlink.SCOPE_LINK}
		if err := h.RouteDel(r); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("remove route %s from %s: %w", a, l.Attrs().Name, err)
		}
	}
	return nil
}

// syncAddrs makes the global addresses of l exactly want, as /32 and /128.
func syncAddrs(h *netlink.Handle, l netlink.Link, want []netip.Addr) error {
	have, err := h.AddrList(l, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("list addresses of %s: %w", l.Attrs().Name, err)
	}
	wanted := map[netip.Addr]bool{}
	for _, a := range want {
		wanted[a] = true
		if err := h.AddrReplace(l, hostAddr(a)); err != nil {
			return fmt.Errorf("add address %s to %s: %w", a, l.Attrs().Name, err)
		}
	}
	for i := range have {
		a, ok := netip.AddrFromSlice(have[i].IP)
		if !ok || a.IsLinkLocalUnicast() || wanted[a.Unmap()] {
			continue
		}
		if err := h.AddrDel(l, &have[i]); err != nil {
			return fmt.Errorf("remove address %s from %s: %w", a, l.Attrs().Name, err)
		}
	}
	return nil
}

func hostNet(a netip.Addr) *net.IPNet {
	return &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}
}

// ensureRx opens the fou receive ports for the inner families v4 and v6. A port
// that is open with the same settings is kept, one open with other settings is an
// error, as it belongs to something else.
func (d *Driver) ensureRx(h *netlink.Handle, outer tunnel.Family, v4, v6 bool) error {
	ports, err := d.rxPorts(outer, v4, v6)
	if err != nil {
		return err
	}
	for _, p := range ports {
		have, err := h.FouList(p.af)
		if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
			return fmt.Errorf("list fou ports (is the fou module loaded?): %w", err)
		}
		found := false
		for _, f := range have {
			if f.Port != int(p.port) {
				continue
			}
			if f.EncapType != p.typ || f.Protocol != p.proto {
				return fmt.Errorf("UDP port %d is already a fou receive port with other settings (type %d, protocol %d)", p.port, f.EncapType, f.Protocol)
			}
			found = true
		}
		if found {
			continue
		}
		if err := d.fouAdd(p); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("open fou receive port %d (is the fou module loaded?): %w", p.port, err)
		}
	}
	return nil
}
