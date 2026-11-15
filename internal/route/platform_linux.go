// SPDX-License-Identifier: GPL-3.0-only

package route

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"

	"github.com/Ruakij/podexit/internal/addr"
)

// FlushConntrack deletes the conntrack entries that have a as original or reply
// source or destination, and returns how many it deleted. The gateway calls it
// when a peer goes away, so a pod that reuses the tunnel address starts clean.
func (r *Router) FlushConntrack(a netip.Addr) (uint, error) {
	a = a.Unmap()
	if !a.IsValid() {
		return 0, fmt.Errorf("flush conntrack: invalid address")
	}
	var filters []netlink.CustomConntrackFilter
	for _, t := range []netlink.ConntrackFilterType{
		netlink.ConntrackOrigSrcIP, netlink.ConntrackOrigDstIP, netlink.ConntrackReplySrcIP, netlink.ConntrackReplyDstIP,
	} {
		f := &netlink.ConntrackFilter{}
		if err := f.AddIP(t, a.AsSlice()); err != nil {
			return 0, err
		}
		filters = append(filters, f)
	}
	family := netlink.InetFamily(netlink.FAMILY_V4)
	if addr.FamilyOf(a) == addr.IPv6 {
		family = netlink.InetFamily(netlink.FAMILY_V6)
	}
	n, err := r.h.ConntrackDeleteFilters(netlink.ConntrackTable, family, filters...)
	if err != nil {
		return n, fmt.Errorf("flush conntrack of %s: %w", a, err)
	}
	return n, nil
}

// dumpInterrupted reports whether the kernel changed the table during a dump, so
// the result may be inconsistent and the dump should be read again.
func dumpInterrupted(err error) bool { return errors.Is(err, netlink.ErrDumpInterrupted) }
