// SPDX-License-Identifier: GPL-3.0-only

package exit

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestIsDefaultVia(t *testing.T) {
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	_, cidr, _ := net.ParseCIDR("10.0.0.0/8")
	cases := []struct {
		name string
		r    netlink.Route
		want bool
	}{
		{"default dst", netlink.Route{Type: unix.RTN_UNICAST, Dst: def, LinkIndex: 3}, true},
		{"default without dst", netlink.Route{Type: unix.RTN_UNICAST, LinkIndex: 3}, true},
		{"other device", netlink.Route{Type: unix.RTN_UNICAST, Dst: def, LinkIndex: 4}, false},
		{"not default", netlink.Route{Type: unix.RTN_UNICAST, Dst: cidr, LinkIndex: 3}, false},
		{"blackhole", netlink.Route{Type: unix.RTN_BLACKHOLE, Dst: def, LinkIndex: 3}, false},
		{"multipath", netlink.Route{Type: unix.RTN_UNICAST, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 9}, {LinkIndex: 3}}}, true},
	}
	for _, c := range cases {
		if got := isDefaultVia(c.r, 3); got != c.want {
			t.Errorf("%s = %v", c.name, got)
		}
	}
}
