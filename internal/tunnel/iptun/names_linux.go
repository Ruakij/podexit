// SPDX-License-Identifier: GPL-3.0-only

package iptun

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"regexp"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/tunnel"
)

// Inner families of a device: one of the two, or both in one device (ip6tnl mode any).
const (
	tagIPv4 = '4'
	tagIPv6 = '6'
	tagBoth = 'a'
)

// Encapsulation types of the kernel (TUNNEL_ENCAP_*).
const (
	encapNone uint16 = 0
	encapFOU  uint16 = 1
	encapGUE  uint16 = 2
)

// ip6tnlIgnoreEncapLimit is IP6_TNL_F_IGN_ENCAP_LIMIT. Without it the kernel adds an
// 8 byte destination option to every packet, which the overhead table does not count.
const ip6tnlIgnoreEncapLimit = 0x1

// gatewayName is the device of the peer with pod IP pod on the gateway. The name is
// 15 characters at most, the limit of IFNAMSIZ, and a function of the pod IP alone.
func gatewayName(tag byte, pod netip.Addr) string {
	sum := sha256.Sum256(pod.Unmap().AsSlice())
	return fmt.Sprintf("pe%c%x", tag, sum[:6])
}

var gatewayNameRE = regexp.MustCompile(`^pe[46a][0-9a-f]{12}$`)

// clientName is the device towards the gateway in the client pod.
func clientName(tag byte) string {
	if tag == tagBoth {
		return "podexit"
	}
	return fmt.Sprintf("podexit%c", tag)
}

// ClientDevice names, for the route package. A tunnel that carries both inner
// families in one device uses ClientDeviceBoth for both.
const (
	ClientDeviceIPv4 = "podexit4"
	ClientDeviceIPv6 = "podexit6"
	ClientDeviceBoth = "podexit"
)

// plan is one device of a peer.
type plan struct {
	tag byte
	// typ is the kernel link type: ipip, sit or ip6tnl.
	typ string
	// proto is the inner protocol of an ip6tnl device, 0 for mode any.
	proto uint8
	encap uint16
	dport uint16
}

// plans returns the devices a peer needs for the inner families v4 and v6 over
// outer packets of family outer.
func (d *Driver) plans(outer tunnel.Family, v4, v6 bool) ([]plan, error) {
	var encap uint16
	switch d.name {
	case tunnel.FOU:
		encap = encapFOU
	case tunnel.GUE:
		encap = encapGUE
	}
	port := func(f tunnel.Family) (uint16, error) {
		var p uint16
		switch {
		case d.name == tunnel.GUE:
			p = d.cfg.GUEPort
		case d.name == tunnel.FOU && f == tunnel.IPv4:
			p = d.cfg.FOUPortIPv4
		case d.name == tunnel.FOU:
			p = d.cfg.FOUPortIPv6
		default:
			return 0, nil
		}
		if p == 0 {
			return 0, fmt.Errorf("tunnel driver %s has no UDP port for inner %s", d.name, f)
		}
		return p, nil
	}
	if !v4 && !v6 {
		return nil, fmt.Errorf("peer has no tunnel address")
	}
	var out []plan
	if outer == tunnel.IPv4 {
		if v4 {
			p, err := port(tunnel.IPv4)
			if err != nil {
				return nil, err
			}
			out = append(out, plan{tag: tagIPv4, typ: "ipip", encap: encap, dport: p})
		}
		if v6 {
			p, err := port(tunnel.IPv6)
			if err != nil {
				return nil, err
			}
			out = append(out, plan{tag: tagIPv6, typ: "sit", encap: encap, dport: p})
		}
		return out, nil
	}
	if d.name == tunnel.FOU {
		if v4 && v6 {
			return nil, tunnel.CheckFamilies(d.name, outer, []tunnel.Family{tunnel.IPv4, tunnel.IPv6})
		}
		if v4 {
			p, err := port(tunnel.IPv4)
			if err != nil {
				return nil, err
			}
			return []plan{{tag: tagIPv4, typ: "ip6tnl", proto: unix.IPPROTO_IPIP, encap: encap, dport: p}}, nil
		}
		p, err := port(tunnel.IPv6)
		if err != nil {
			return nil, err
		}
		return []plan{{tag: tagIPv6, typ: "ip6tnl", proto: unix.IPPROTO_IPV6, encap: encap, dport: p}}, nil
	}
	// gue and ipip: the inner protocol is in the encapsulation or the outer header,
	// so one device in mode any takes both families.
	p, err := port(tunnel.IPv4)
	if err != nil {
		return nil, err
	}
	return []plan{{tag: tagBoth, typ: "ip6tnl", encap: encap, dport: p}}, nil
}

// rxPort is a receive port of the fou module.
type rxPort struct {
	af    int
	port  uint16
	proto int
	typ   int
}

// rxPorts returns the receive ports for the inner families v4 and v6.
func (d *Driver) rxPorts(outer tunnel.Family, v4, v6 bool) ([]rxPort, error) {
	af := unix.AF_INET
	if outer == tunnel.IPv6 {
		af = unix.AF_INET6
	}
	switch d.name {
	case tunnel.GUE:
		if d.cfg.GUEPort == 0 {
			return nil, fmt.Errorf("tunnel driver gue has no UDP port")
		}
		return []rxPort{{af: af, port: d.cfg.GUEPort, typ: netlink.FOU_ENCAP_GUE}}, nil
	case tunnel.FOU:
		var out []rxPort
		if v4 {
			if d.cfg.FOUPortIPv4 == 0 {
				return nil, fmt.Errorf("tunnel driver fou has no UDP port for inner IPv4")
			}
			out = append(out, rxPort{af: af, port: d.cfg.FOUPortIPv4, proto: unix.IPPROTO_IPIP, typ: netlink.FOU_ENCAP_DIRECT})
		}
		if v6 {
			if d.cfg.FOUPortIPv6 == 0 {
				return nil, fmt.Errorf("tunnel driver fou has no UDP port for inner IPv6")
			}
			out = append(out, rxPort{af: af, port: d.cfg.FOUPortIPv6, proto: unix.IPPROTO_IPV6, typ: netlink.FOU_ENCAP_DIRECT})
		}
		return out, nil
	}
	return nil, nil
}
