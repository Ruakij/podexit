// SPDX-License-Identifier: GPL-3.0-only

package nlutil

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Dump reads a netlink dump again when the kernel interrupted it: the table
// changed during the read, so the result may be incomplete or inconsistent. An
// interruption that persists is returned as the error.
func Dump[T any](read func() (T, error)) (T, error) {
	out, err := read()
	for attempt := 1; attempt < 3 && errors.Is(err, netlink.ErrDumpInterrupted); attempt++ {
		out, err = read()
	}
	return out, err
}

// HostNet is the /32 or /128 network of a.
func HostNet(a netip.Addr) *net.IPNet {
	return &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}
}

// HostAddr is a /32 or /128 address without duplicate address detection, so it is
// usable at once.
func HostAddr(a netip.Addr) *netlink.Addr {
	return &netlink.Addr{IPNet: HostNet(a), Flags: unix.IFA_F_NODAD}
}

// DeleteLink removes the device name. A missing device is fine.
func DeleteLink(h *netlink.Handle, name string) error {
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

// HostRoutes returns the destinations of the host routes (/32 and /128) into l in
// the main table, sorted. Link-local and multicast destinations are left out.
func HostRoutes(h *netlink.Handle, l netlink.Link) ([]netip.Addr, error) {
	routes, err := Dump(func() ([]netlink.Route, error) { return h.RouteList(l, netlink.FAMILY_ALL) })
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

// AddRoute adds the host route to a into l, replacing an existing one.
func AddRoute(h *netlink.Handle, l netlink.Link, a netip.Addr) error {
	r := &netlink.Route{LinkIndex: l.Attrs().Index, Dst: HostNet(a), Scope: netlink.SCOPE_LINK}
	if err := h.RouteReplace(r); err != nil {
		return fmt.Errorf("route %s into %s: %w", a, l.Attrs().Name, err)
	}
	return nil
}

// DelRoute removes the host route to a from l. A missing route is fine.
func DelRoute(h *netlink.Handle, l netlink.Link, a netip.Addr) error {
	r := &netlink.Route{LinkIndex: l.Attrs().Index, Dst: HostNet(a), Scope: netlink.SCOPE_LINK}
	if err := h.RouteDel(r); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("remove route %s from %s: %w", a, l.Attrs().Name, err)
	}
	return nil
}

// SyncRoutes makes the host routes into l exactly the addresses in want.
func SyncRoutes(h *netlink.Handle, l netlink.Link, want []netip.Addr) error {
	have, err := HostRoutes(h, l)
	if err != nil {
		return err
	}
	wanted := map[netip.Addr]bool{}
	for _, a := range want {
		wanted[a] = true
		if err := AddRoute(h, l, a); err != nil {
			return err
		}
	}
	for _, a := range have {
		if !wanted[a] {
			if err := DelRoute(h, l, a); err != nil {
				return err
			}
		}
	}
	return nil
}

// SyncAddrs makes the global addresses of l exactly want, as /32 and /128.
func SyncAddrs(h *netlink.Handle, l netlink.Link, want []netip.Addr) error {
	have, err := Dump(func() ([]netlink.Addr, error) { return h.AddrList(l, netlink.FAMILY_ALL) })
	if err != nil {
		return fmt.Errorf("list addresses of %s: %w", l.Attrs().Name, err)
	}
	wanted := map[netip.Addr]bool{}
	for _, a := range want {
		wanted[a] = true
		if err := h.AddrReplace(l, HostAddr(a)); err != nil {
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
