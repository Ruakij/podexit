// SPDX-License-Identifier: GPL-3.0-only

// Package addr maps a pod IP to its tunnel addresses. Nothing is allocated or
// stored: the gateway and the pod derive the same address from the pod IP alone.
//
// IPv4: the tunnel prefix is one bit shorter than the pod CIDR. Its lower half
// maps the pod CIDR one to one by host bits. Its upper half holds the gateway
// (first usable address) and the static range (the rest, without the broadcast
// address).
//
// IPv6: the tunnel prefix is a /64. The gateway has ::1, ::2 to ::ffff is the
// static range. Every other pod gets 64 bits of SHA-256 over its pod IP, rehashed
// while the result falls into ::0 to ::ffff.
//
// All functions are pure and use net/netip only.
package addr

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// maxReservedSuffix is the last host part of the IPv6 gateway and static range.
// Hashed addresses never fall into 0..maxReservedSuffix.
const maxReservedSuffix = 0xffff

// Config is the addressing scheme of one gateway. A family whose tunnel prefix is
// the zero Prefix is off. Build it with New, which checks the shape.
type Config struct {
	// PodCIDRIPv4 is the cluster pod CIDR the IPv4 tunnel mirrors. Zero when the
	// IPv4 tunnel is off.
	PodCIDRIPv4 netip.Prefix
	// TunnelIPv4 is one bit shorter than PodCIDRIPv4.
	TunnelIPv4 netip.Prefix
	// TunnelIPv6 is a /64.
	TunnelIPv6 netip.Prefix
}

// New checks the prefixes and returns the Config. An empty tunnelIPv4 switches
// IPv4 off (podCIDRIPv4 is then ignored), an empty tunnelIPv6 switches IPv6 off.
// At least one family has to stay on.
func New(podCIDRIPv4, tunnelIPv4, tunnelIPv6 netip.Prefix) (Config, error) {
	var c Config
	var errs []error
	if tunnelIPv4.IsValid() {
		switch {
		case !tunnelIPv4.Addr().Is4():
			errs = append(errs, fmt.Errorf("tunnel IPv4 prefix %s is not IPv4", tunnelIPv4))
		case tunnelIPv4 != tunnelIPv4.Masked():
			errs = append(errs, fmt.Errorf("tunnel IPv4 prefix %s has host bits set", tunnelIPv4))
		case !podCIDRIPv4.IsValid() || !podCIDRIPv4.Addr().Is4():
			errs = append(errs, fmt.Errorf("pod CIDR %s is not an IPv4 prefix", podCIDRIPv4))
		case podCIDRIPv4 != podCIDRIPv4.Masked():
			errs = append(errs, fmt.Errorf("pod CIDR %s has host bits set", podCIDRIPv4))
		case podCIDRIPv4.Bits() != tunnelIPv4.Bits()+1:
			errs = append(errs, fmt.Errorf("tunnel IPv4 prefix %s must be exactly one bit shorter than pod CIDR %s", tunnelIPv4, podCIDRIPv4))
		case podCIDRIPv4.Bits() > 30:
			errs = append(errs, fmt.Errorf("pod CIDR %s is too small for a gateway and a static range", podCIDRIPv4))
		default:
			c.PodCIDRIPv4, c.TunnelIPv4 = podCIDRIPv4, tunnelIPv4
		}
	}
	if tunnelIPv6.IsValid() {
		switch {
		case !tunnelIPv6.Addr().Is6() || tunnelIPv6.Addr().Is4In6():
			errs = append(errs, fmt.Errorf("tunnel IPv6 prefix %s is not IPv6", tunnelIPv6))
		case tunnelIPv6.Bits() != 64:
			errs = append(errs, fmt.Errorf("tunnel IPv6 prefix %s must be a /64", tunnelIPv6))
		case tunnelIPv6 != tunnelIPv6.Masked():
			errs = append(errs, fmt.Errorf("tunnel IPv6 prefix %s has host bits set", tunnelIPv6))
		default:
			c.TunnelIPv6 = tunnelIPv6
		}
	}
	if !tunnelIPv4.IsValid() && !tunnelIPv6.IsValid() {
		errs = append(errs, errors.New("both tunnel families are off"))
	}
	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return c, nil
}

// Has reports whether the tunnel of family f is on.
func (c Config) Has(f Family) bool {
	switch f {
	case IPv4:
		return c.TunnelIPv4.IsValid()
	case IPv6:
		return c.TunnelIPv6.IsValid()
	}
	return false
}

// Active returns the families that are on, IPv4 first.
func (c Config) Active() []Family {
	var out []Family
	for _, f := range Families {
		if c.Has(f) {
			out = append(out, f)
		}
	}
	return out
}

// Prefix returns the tunnel prefix of family f, the zero Prefix if f is off.
func (c Config) Prefix(f Family) netip.Prefix {
	switch f {
	case IPv4:
		return c.TunnelIPv4
	case IPv6:
		return c.TunnelIPv6
	}
	return netip.Prefix{}
}

// Pod returns the tunnel address of the pod with IP pod in family f. The pod IP
// can be of either family: the IPv4 mapping needs a pod IP inside PodCIDRIPv4, the
// IPv6 hash takes any address.
func (c Config) Pod(pod netip.Addr, f Family) (netip.Addr, error) {
	switch f {
	case IPv4:
		return c.PodIPv4(pod)
	case IPv6:
		return c.PodIPv6(pod)
	}
	return netip.Addr{}, fmt.Errorf("invalid family %d", uint8(f))
}

// PodTunnel returns the tunnel address of a pod in family f: static if it is set,
// otherwise the one derived from the pod IP. The zero address with no error means
// the pod has none in f: an IPv6 only pod has no derived IPv4 address. The gateway
// and the client call it with the same arguments, which keeps their addresses equal.
func (c Config) PodTunnel(pod netip.Addr, f Family, static netip.Addr) (netip.Addr, error) {
	if static.IsValid() {
		return static, nil
	}
	if f == IPv4 && pod.Unmap().Is6() {
		return netip.Addr{}, nil
	}
	return c.Pod(pod, f)
}

// PodIPv4 maps pod one to one into the lower half of the IPv4 tunnel prefix. pod
// has to be an IPv4 address inside the pod CIDR.
func (c Config) PodIPv4(pod netip.Addr) (netip.Addr, error) {
	if !c.TunnelIPv4.IsValid() {
		return netip.Addr{}, errors.New("IPv4 tunnel is off")
	}
	pod = pod.Unmap()
	if !pod.Is4() || !c.PodCIDRIPv4.Contains(pod) {
		return netip.Addr{}, fmt.Errorf("pod IP %s is not inside pod CIDR %s", pod, c.PodCIDRIPv4)
	}
	hostMask := uint32(1)<<(32-c.PodCIDRIPv4.Bits()) - 1
	return fromU32(toU32(c.TunnelIPv4.Addr()) | toU32(pod)&hostMask), nil
}

// PodIPFromTunnelIPv4 reverses PodIPv4: it returns the pod IP that maps to t. It
// reports false for t outside the lower half of the tunnel prefix.
func (c Config) PodIPFromTunnelIPv4(t netip.Addr) (netip.Addr, bool) {
	if !c.TunnelIPv4.IsValid() || !t.Is4() || !c.TunnelIPv4.Contains(t) {
		return netip.Addr{}, false
	}
	hostMask := uint32(1)<<(32-c.PodCIDRIPv4.Bits()) - 1
	if toU32(t)&^hostMask != toU32(c.TunnelIPv4.Addr()) {
		return netip.Addr{}, false
	}
	return fromU32(toU32(c.PodCIDRIPv4.Addr()) | toU32(t)&hostMask), true
}

// PodIPv6 derives the IPv6 tunnel address of pod from SHA-256 over its 16-byte
// form (an IPv4 address in its IPv4-mapped form). The host part is rehashed with
// SHA-256 of the previous digest while it falls into the reserved range ::0 to
// ::ffff, so a hashed address never equals the gateway or a static address.
func (c Config) PodIPv6(pod netip.Addr) (netip.Addr, error) {
	if !c.TunnelIPv6.IsValid() {
		return netip.Addr{}, errors.New("IPv6 tunnel is off")
	}
	if !pod.IsValid() {
		return netip.Addr{}, errors.New("invalid pod IP")
	}
	b := pod.WithZone("").As16()
	host := hostPart(sha256.Sum256(b[:]), func(d [32]byte) [32]byte { return sha256.Sum256(d[:]) })
	return c.v6(host), nil
}

// hostPart takes the first 64 bits of digest and rehashes while they fall into the
// reserved range.
func hostPart(digest [32]byte, rehash func([32]byte) [32]byte) uint64 {
	host := binary.BigEndian.Uint64(digest[:8])
	for host <= maxReservedSuffix {
		digest = rehash(digest)
		host = binary.BigEndian.Uint64(digest[:8])
	}
	return host
}

func (c Config) v6(host uint64) netip.Addr {
	b := c.TunnelIPv6.Addr().As16()
	binary.BigEndian.PutUint64(b[8:], host)
	return netip.AddrFrom16(b)
}

// Gateway returns the fixed tunnel address of the gateway in family f, the zero
// Addr if f is off. For IPv4 it is the first usable address of the upper half
// (198.19.0.1 for 198.18.0.0/15), for IPv6 it is <prefix>::1.
func (c Config) Gateway(f Family) netip.Addr {
	switch f {
	case IPv4:
		if c.TunnelIPv4.IsValid() {
			return fromU32(c.upperV4() + 1)
		}
	case IPv6:
		if c.TunnelIPv6.IsValid() {
			return c.v6(1)
		}
	}
	return netip.Addr{}
}

// StaticRange returns the first and last address of the static range of family f,
// both inclusive, and false if f is off.
func (c Config) StaticRange(f Family) (first, last netip.Addr, ok bool) {
	switch f {
	case IPv4:
		if c.TunnelIPv4.IsValid() {
			up := c.upperV4()
			size := uint32(1) << (32 - c.TunnelIPv4.Bits() - 1)
			return fromU32(up + 2), fromU32(up + size - 2), true
		}
	case IPv6:
		if c.TunnelIPv6.IsValid() {
			return c.v6(2), c.v6(maxReservedSuffix), true
		}
	}
	return netip.Addr{}, netip.Addr{}, false
}

// IsStatic reports whether a lies in the static range of its family.
func (c Config) IsStatic(a netip.Addr) bool {
	f := FamilyOf(a)
	first, last, ok := c.StaticRange(f)
	if !ok {
		return false
	}
	a = a.Unmap()
	return a.Compare(first) >= 0 && a.Compare(last) <= 0
}

// upperV4 is the first address of the upper half of the IPv4 tunnel prefix.
func (c Config) upperV4() uint32 {
	return toU32(c.TunnelIPv4.Addr()) | uint32(1)<<(32-c.PodCIDRIPv4.Bits())
}

func toU32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func fromU32(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
