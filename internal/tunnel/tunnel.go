// SPDX-License-Identifier: GPL-3.0-only

// Package tunnel is the contract of the tunnel drivers: the Driver interface, the
// configuration types it takes, the overhead and port of each driver and a registry.
// The drivers (fou, gue, ipip, vxlan) register themselves from their own packages.
package tunnel

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/Ruakij/podexit/internal/addr"
)

// Family is an IP family, as in package addr.
type Family = addr.Family

const (
	IPv4 = addr.IPv4
	IPv6 = addr.IPv6
)

// ErrNoDevice is wrapped by AddPeer when the device of the side set up is gone,
// which only another setup brings back.
var ErrNoDevice = errors.New("tunnel device is gone")

// Driver names, as used by -tunnel-driver.
const (
	FOU   = "fou"
	GUE   = "gue"
	IPIP  = "ipip"
	VXLAN = "vxlan"
)

// Names returns the driver names in documentation order, the default first.
func Names() []string { return []string{FOU, GUE, IPIP, VXLAN} }

// IsName reports whether name is one of the driver names. A name can be valid
// without a registered driver.
func IsName(name string) bool {
	for _, n := range Names() {
		if n == name {
			return true
		}
	}
	return false
}

// Default ports of the drivers.
const (
	DefaultFOUPortIPv4 = 5555
	DefaultFOUPortIPv6 = 5556
	DefaultGUEPort     = 5557
	// DefaultVXLANPort is the IANA VXLAN port. The Linux default 8472 is the Cilium
	// tunnel port, which Cilium drops for pod traffic.
	DefaultVXLANPort = 4789
	DefaultVXLANID   = 42
)

// MinIPv6MTU is the smallest MTU IPv6 works with.
const MinIPv6MTU = 1280

// Overhead of each driver in bytes per packet, by the family of the outer packet.
const (
	OverheadFOUIPv4   = 28
	OverheadFOUIPv6   = 48
	OverheadGUEIPv4   = 32
	OverheadGUEIPv6   = 52
	OverheadIPIPIPv4  = 20
	OverheadIPIPIPv6  = 40
	OverheadVXLANIPv4 = 50
	OverheadVXLANIPv6 = 70
)

// OverheadOf returns the per packet overhead of the named driver with outer
// packets of family outer. The tunnel MTU is the link MTU minus this.
func OverheadOf(driver string, outer Family) (int, error) {
	table := map[string][2]int{
		FOU:   {OverheadFOUIPv4, OverheadFOUIPv6},
		GUE:   {OverheadGUEIPv4, OverheadGUEIPv6},
		IPIP:  {OverheadIPIPIPv4, OverheadIPIPIPv6},
		VXLAN: {OverheadVXLANIPv4, OverheadVXLANIPv6},
	}
	o, ok := table[driver]
	if !ok {
		return 0, fmt.Errorf("unknown tunnel driver %q", driver)
	}
	switch outer {
	case IPv4:
		return o[0], nil
	case IPv6:
		return o[1], nil
	}
	return 0, fmt.Errorf("invalid outer family %d", uint8(outer))
}

// Port is a UDP port the nft rules open on the gateway pod IP.
type Port struct {
	// Family is the inner family the port carries. Zero: both.
	Family Family
	// Proto is "udp".
	Proto  string
	Number uint16
}

// Peer is one routed pod, or the gateway seen from a client.
type Peer struct {
	// PodIP is the pod IP, the outer address of the tunnel. Its family is the outer
	// family.
	PodIP netip.Addr
	// IPv4 and IPv6 are the tunnel addresses. The zero Addr means the family is not
	// routed for this peer.
	IPv4, IPv6 netip.Addr
}

// Config is what both sides share and what Check looks at. It holds the driver
// settings, not the addresses.
type Config struct {
	// OuterFamily is the family of the outer packets, the pod IP family.
	OuterFamily Family
	// Families are the inner families the tunnel carries.
	Families []Family
	// UDP ports and vxlan id, used by the driver that needs them.
	FOUPortIPv4, FOUPortIPv6 uint16
	GUEPort                  uint16
	VXLANPort                uint16
	VXLANID                  uint32
}

// GatewayConfig is the configuration of the gateway side.
type GatewayConfig struct {
	Config
	// Self is the gateway pod IP and its tunnel addresses.
	Self Peer
	// TunnelIPv4 and TunnelIPv6 are the tunnel prefixes, zero for a family that is off.
	TunnelIPv4, TunnelIPv6 netip.Prefix
	// MTU is the tunnel MTU, already reduced by the overhead.
	MTU int
}

// ClientConfig is the configuration of the client side, derived from the sidecar
// arguments and the pod interface.
type ClientConfig struct {
	Config
	// Self is the pod IP of the client and its tunnel addresses.
	Self Peer
	// MTU is the tunnel MTU.
	MTU int
}

// Driver is one tunnel type. All drivers use netlink and no external binary. A
// driver instance serves one side of one network namespace.
type Driver interface {
	// SetupGateway creates what exists once on the gateway, such as the vxlan
	// device. It is idempotent: a rerun adopts the kernel state left behind.
	SetupGateway(cfg GatewayConfig) error
	// AddPeer creates the devices, addresses and routes for one pod. It is
	// idempotent.
	AddPeer(p Peer) error
	// RemovePeer deletes what AddPeer created. It succeeds if the peer is gone.
	RemovePeer(p Peer) error
	// Peers lists the peers found in kernel state, for the diff against the wanted
	// peers.
	Peers() ([]Peer, error)

	// SetupClient builds the tunnel to the gateway gw in the client pod. It is
	// idempotent, so the client can rebuild after the gateway changed.
	SetupClient(cfg ClientConfig, gw Peer) error

	// Overhead is the bytes per packet the driver adds with outer packets of family
	// outer. It matches OverheadOf for the driver.
	Overhead(outer Family) int
	// Ports are the UDP ports the nft rules open, per inner family. It matches
	// PortsFor with the configuration of SetupGateway or SetupClient.
	Ports() []Port
	// Check verifies structural limits (see CheckFamilies) and kernel prerequisites
	// such as loaded modules and the kernel version. It runs at start, before any
	// device is created.
	Check(cfg Config) error
}

// ClientDeviceNamer is implemented by the drivers that build a device per inner
// family or one for both on the client. After SetupClient, ClientDevice returns the
// device that carries family f, empty if f is not routed. The route package points
// the default routes into it.
type ClientDeviceNamer interface {
	ClientDevice(f Family) string
}

// PeerDeviceNamer is implemented by the drivers that build gateway devices per
// peer (fou, gue, ipip). After SetupGateway, PeerDevices returns the device of p
// that carries each inner family, empty for a family p does not route. One device
// that carries both families is returned twice. The nft rules match peers by it.
type PeerDeviceNamer interface {
	PeerDevices(p Peer) (dev4, dev6 string)
}

// CheckFamilies reports whether driver can carry the inner families over outer
// packets of the given family. It is the part of Driver.Check that needs no kernel,
// so the configuration validation can use it.
func CheckFamilies(driver string, outer Family, inner []Family) error {
	if !IsName(driver) {
		return fmt.Errorf("unknown tunnel driver %q", driver)
	}
	if outer != IPv4 && outer != IPv6 {
		return fmt.Errorf("invalid outer family %d", uint8(outer))
	}
	if len(inner) == 0 {
		return errors.New("no inner family")
	}
	if driver == FOU && outer == IPv6 && len(inner) > 1 {
		// FOU has no header of its own, so the receiver knows the inner family only
		// from the port. The kernel keys ip6tnl devices by their endpoint pair, so a
		// second device with another port between the same two pod IPs fails.
		return errors.New("tunnel driver fou carries only one inner family over outer IPv6, use gue for both")
	}
	return nil
}

// PortsFor returns the UDP ports of driver for cfg: fou one port per inner family,
// gue and vxlan one port for both, ipip none.
func PortsFor(driver string, cfg Config) []Port {
	switch driver {
	case FOU:
		var out []Port
		for _, f := range cfg.Families {
			n := cfg.FOUPortIPv4
			if f == IPv6 {
				n = cfg.FOUPortIPv6
			}
			out = append(out, Port{Family: f, Proto: "udp", Number: n})
		}
		return out
	case GUE:
		return []Port{{Proto: "udp", Number: cfg.GUEPort}}
	case VXLAN:
		return []Port{{Proto: "udp", Number: cfg.VXLANPort}}
	}
	return nil
}
