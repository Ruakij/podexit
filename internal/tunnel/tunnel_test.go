// SPDX-License-Identifier: GPL-3.0-only

package tunnel

import (
	"reflect"
	"strings"
	"testing"
)

func TestOverheadOf(t *testing.T) {
	tests := []struct {
		driver string
		outer  Family
		want   int
	}{
		{FOU, IPv4, 28}, {FOU, IPv6, 48},
		{GUE, IPv4, 32}, {GUE, IPv6, 52},
		{IPIP, IPv4, 20}, {IPIP, IPv6, 40},
		{VXLAN, IPv4, 50}, {VXLAN, IPv6, 70},
	}
	for _, tt := range tests {
		got, err := OverheadOf(tt.driver, tt.outer)
		if err != nil || got != tt.want {
			t.Errorf("OverheadOf(%s, %v) = %d, %v, want %d", tt.driver, tt.outer, got, err, tt.want)
		}
	}
	if _, err := OverheadOf("wireguard", IPv4); err == nil {
		t.Error("unknown driver accepted")
	}
	if _, err := OverheadOf(FOU, 0); err == nil {
		t.Error("invalid outer family accepted")
	}
}

func TestOverheadIsHeadersPlusEncapsulation(t *testing.T) {
	// Outer IP header, optional UDP header, optional encapsulation header.
	if OverheadFOUIPv4 != 20+8 || OverheadFOUIPv6 != 40+8 ||
		OverheadGUEIPv4 != OverheadFOUIPv4+4 || OverheadGUEIPv6 != OverheadFOUIPv6+4 ||
		OverheadIPIPIPv4 != 20 || OverheadIPIPIPv6 != 40 ||
		OverheadVXLANIPv4 != 20+8+8+14 || OverheadVXLANIPv6 != 40+8+8+14 {
		t.Error("overhead constants disagree with the header sizes")
	}
}

func TestCheckFamilies(t *testing.T) {
	both := []Family{IPv4, IPv6}
	tests := []struct {
		name   string
		driver string
		outer  Family
		inner  []Family
		want   string
	}{
		{"fou outer v4 both", FOU, IPv4, both, ""},
		{"fou outer v6 one", FOU, IPv6, []Family{IPv6}, ""},
		{"fou outer v6 one v4", FOU, IPv6, []Family{IPv4}, ""},
		{"fou outer v6 both", FOU, IPv6, both, "use gue"},
		{"gue outer v6 both", GUE, IPv6, both, ""},
		{"ipip outer v6 both", IPIP, IPv6, both, ""},
		{"vxlan outer v6 both", VXLAN, IPv6, both, ""},
		{"unknown driver", "geneve", IPv4, both, "unknown tunnel driver"},
		{"no inner family", FOU, IPv4, nil, "no inner family"},
		{"bad outer", FOU, 0, both, "invalid outer family"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckFamilies(tt.driver, tt.outer, tt.inner)
			switch {
			case tt.want == "" && err != nil:
				t.Errorf("unexpected error %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestPortsFor(t *testing.T) {
	cfg := Config{
		Families:    []Family{IPv4, IPv6},
		FOUPortIPv4: 5555, FOUPortIPv6: 5556, GUEPort: 5557, VXLANPort: 4789,
	}
	tests := []struct {
		driver string
		cfg    Config
		want   []Port
	}{
		{FOU, cfg, []Port{{IPv4, "udp", 5555}, {IPv6, "udp", 5556}}},
		{GUE, cfg, []Port{{0, "udp", 5557}}},
		{VXLAN, cfg, []Port{{0, "udp", 4789}}},
		{IPIP, cfg, nil},
	}
	for _, tt := range tests {
		if got := PortsFor(tt.driver, tt.cfg); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("PortsFor(%s) = %v, want %v", tt.driver, got, tt.want)
		}
	}
	v6 := cfg
	v6.Families = []Family{IPv6}
	if got := PortsFor(FOU, v6); !reflect.DeepEqual(got, []Port{{IPv6, "udp", 5556}}) {
		t.Errorf("fou with IPv6 only = %v", got)
	}
}

func TestNames(t *testing.T) {
	if got := Names(); !reflect.DeepEqual(got, []string{"fou", "gue", "ipip", "vxlan"}) {
		t.Errorf("Names() = %v", got)
	}
	if !IsName("gue") || IsName("geneve") || IsName("") {
		t.Error("IsName disagrees")
	}
}
