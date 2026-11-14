// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux

package route

import (
	"errors"
	"net/netip"
)

// FlushConntrack needs Linux, as does the rest of the netlink calls in practice.
func (r *Router) FlushConntrack(netip.Addr) (uint, error) {
	return 0, errors.New("conntrack needs Linux")
}

func dumpInterrupted(error) bool { return false }
