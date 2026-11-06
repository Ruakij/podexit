// SPDX-License-Identifier: GPL-3.0-only

package addr

import (
	"fmt"
	"net/netip"
)

// Family is an IP family. The zero value means "unspecified" and is never valid
// on the wire. Where a field documents "zero: both", it stands for both families.
type Family uint8

const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// Families is both families, IPv4 first.
var Families = []Family{IPv4, IPv6}

// ParseFamily parses "ipv4" or "ipv6".
func ParseFamily(s string) (Family, error) {
	switch s {
	case "ipv4":
		return IPv4, nil
	case "ipv6":
		return IPv6, nil
	}
	return 0, fmt.Errorf("invalid family %q, want ipv4 or ipv6", s)
}

// FamilyOf returns the family of a. An IPv4-mapped IPv6 address counts as IPv4.
// The zero Addr has no family and returns 0.
func FamilyOf(a netip.Addr) Family {
	switch {
	case !a.IsValid():
		return 0
	case a.Unmap().Is4():
		return IPv4
	default:
		return IPv6
	}
}

func (f Family) String() string {
	switch f {
	case IPv4:
		return "ipv4"
	case IPv6:
		return "ipv6"
	}
	return fmt.Sprintf("family(%d)", uint8(f))
}

// MarshalText implements encoding.TextMarshaler.
func (f Family) MarshalText() ([]byte, error) {
	if f != IPv4 && f != IPv6 {
		return nil, fmt.Errorf("invalid family %d", uint8(f))
	}
	return []byte(f.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (f *Family) UnmarshalText(b []byte) error {
	v, err := ParseFamily(string(b))
	if err != nil {
		return err
	}
	*f = v
	return nil
}
