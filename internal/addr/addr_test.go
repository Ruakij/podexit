// SPDX-License-Identifier: GPL-3.0-only

package addr

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"testing"
)

func mustCfg(t *testing.T, pod, t4, t6 string) Config {
	t.Helper()
	p := func(s string) netip.Prefix {
		if s == "" {
			return netip.Prefix{}
		}
		return netip.MustParsePrefix(s)
	}
	c, err := New(p(pod), p(t4), p(t6))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewErrors(t *testing.T) {
	tests := []struct {
		name         string
		pod, t4, t6  string
		wantContains string
	}{
		{"tunnel v4 not one bit shorter", "10.42.0.0/16", "198.16.0.0/14", "", "one bit shorter"},
		{"tunnel v4 same length", "10.42.0.0/16", "198.18.0.0/16", "", "one bit shorter"},
		{"tunnel v4 host bits", "10.42.0.0/16", "198.19.0.0/15", "", "host bits"},
		{"pod cidr host bits", "10.42.1.0/16", "198.18.0.0/15", "", "host bits"},
		{"pod cidr missing", "", "198.18.0.0/15", "", "pod CIDR"},
		{"pod cidr ipv6", "fd42::/16", "198.18.0.0/15", "", "pod CIDR"},
		{"pod cidr too small", "10.42.0.0/31", "198.18.0.0/30", "", "too small"},
		{"tunnel v4 is v6", "10.42.0.0/16", "fd00::/15", "", "not IPv4"},
		{"tunnel v6 not 64", "", "", "fd00::/48", "/64"},
		{"tunnel v6 is v4", "", "", "198.18.0.0/24", "not IPv6"},
		{"tunnel v6 host bits", "", "", "fd00::1/64", "host bits"},
		{"both off", "10.42.0.0/16", "", "", "both tunnel families are off"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := func(s string) netip.Prefix {
				if s == "" {
					return netip.Prefix{}
				}
				return netip.MustParsePrefix(s)
			}
			_, err := New(p(tt.pod), p(tt.t4), p(tt.t6))
			if err == nil || !contains(err.Error(), tt.wantContains) {
				t.Fatalf("New() error = %v, want it to contain %q", err, tt.wantContains)
			}
		})
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestNewIgnoresPodCIDRWithoutTunnel(t *testing.T) {
	c := mustCfg(t, "10.42.0.0/16", "", "fd00::/64")
	if c.Has(IPv4) || c.PodCIDRIPv4.IsValid() || !c.Has(IPv6) {
		t.Errorf("unexpected config %+v", c)
	}
	if got := c.Active(); len(got) != 1 || got[0] != IPv6 {
		t.Errorf("Active() = %v", got)
	}
}

func TestPodIPv4(t *testing.T) {
	c := mustCfg(t, "10.42.0.0/16", "198.18.0.0/15", "")
	tests := []struct{ pod, want string }{
		{"10.42.3.17", "198.18.3.17"},
		{"10.42.0.0", "198.18.0.0"},
		{"10.42.255.255", "198.18.255.255"},
		{"::ffff:10.42.3.17", "198.18.3.17"},
	}
	for _, tt := range tests {
		got, err := c.PodIPv4(netip.MustParseAddr(tt.pod))
		if err != nil || got != netip.MustParseAddr(tt.want) {
			t.Errorf("PodIPv4(%s) = %v, %v, want %s", tt.pod, got, err, tt.want)
		}
	}
	for _, bad := range []string{"10.43.0.1", "192.168.1.1", "fd42::1"} {
		if _, err := c.PodIPv4(netip.MustParseAddr(bad)); err == nil {
			t.Errorf("PodIPv4(%s) succeeded", bad)
		}
	}
	if _, err := (Config{}).PodIPv4(netip.MustParseAddr("10.42.0.1")); err == nil {
		t.Error("PodIPv4 with the tunnel off succeeded")
	}
}

func TestPodIPv4OddLengths(t *testing.T) {
	// A /24 pod CIDR needs a /23 tunnel, the lower half is a /24.
	c := mustCfg(t, "10.1.2.0/24", "198.18.2.0/23", "")
	got, err := c.PodIPv4(netip.MustParseAddr("10.1.2.77"))
	if err != nil || got != netip.MustParseAddr("198.18.2.77") {
		t.Fatalf("got %v, %v", got, err)
	}
	if gw := c.Gateway(IPv4); gw != netip.MustParseAddr("198.18.3.1") {
		t.Errorf("gateway = %v", gw)
	}
}

func TestPodIPv4InjectiveAndOutsideUpperHalf(t *testing.T) {
	c := mustCfg(t, "10.42.0.0/20", "198.18.0.0/19", "")
	lower := netip.MustParsePrefix("198.18.0.0/20")
	seen := map[netip.Addr]netip.Addr{}
	for a := netip.MustParseAddr("10.42.0.0"); c.PodCIDRIPv4.Contains(a); a = a.Next() {
		got, err := c.PodIPv4(a)
		if err != nil {
			t.Fatal(err)
		}
		if prev, dup := seen[got]; dup {
			t.Fatalf("%s and %s both map to %s", prev, a, got)
		}
		seen[got] = a
		if !lower.Contains(got) || c.IsStatic(got) || got == c.Gateway(IPv4) {
			t.Fatalf("%s maps to %s, which is outside the lower half or reserved", a, got)
		}
		back, ok := c.PodIPFromTunnelIPv4(got)
		if !ok || back != a {
			t.Fatalf("PodIPFromTunnelIPv4(%s) = %v, %v, want %s", got, back, ok, a)
		}
	}
	if len(seen) != 1<<12 {
		t.Errorf("mapped %d pods", len(seen))
	}
}

func TestPodIPFromTunnelIPv4Rejects(t *testing.T) {
	c := mustCfg(t, "10.42.0.0/16", "198.18.0.0/15", "")
	for _, s := range []string{"198.19.0.1", "198.19.0.20", "198.20.0.1", "10.42.0.1"} {
		if _, ok := c.PodIPFromTunnelIPv4(netip.MustParseAddr(s)); ok {
			t.Errorf("PodIPFromTunnelIPv4(%s) succeeded", s)
		}
	}
}

func TestGatewayAndStaticRange(t *testing.T) {
	c := mustCfg(t, "10.42.0.0/16", "198.18.0.0/15", "fd00:172:16::/64")
	if got := c.Gateway(IPv4); got != netip.MustParseAddr("198.19.0.1") {
		t.Errorf("v4 gateway = %v", got)
	}
	if got := c.Gateway(IPv6); got != netip.MustParseAddr("fd00:172:16::1") {
		t.Errorf("v6 gateway = %v", got)
	}
	f4, l4, _ := c.StaticRange(IPv4)
	if f4 != netip.MustParseAddr("198.19.0.2") || l4 != netip.MustParseAddr("198.19.255.254") {
		t.Errorf("v4 static = %v - %v", f4, l4)
	}
	f6, l6, _ := c.StaticRange(IPv6)
	if f6 != netip.MustParseAddr("fd00:172:16::2") || l6 != netip.MustParseAddr("fd00:172:16::ffff") {
		t.Errorf("v6 static = %v - %v", f6, l6)
	}
	tests := []struct {
		a    string
		want bool
	}{
		{"198.19.0.1", false}, // gateway
		{"198.19.0.0", false}, // network address of the upper half
		{"198.19.0.2", true},
		{"198.19.0.20", true},
		{"198.19.255.254", true},
		{"198.19.255.255", false}, // broadcast
		{"198.18.3.17", false},    // lower half, a pod
		{"198.20.0.2", false},
		{"10.42.0.5", false},
		{"fd00:172:16::1", false},
		{"fd00:172:16::2", true},
		{"fd00:172:16::20", true},
		{"fd00:172:16::ffff", true},
		{"fd00:172:16::1:0", false},
		{"fd00:172:17::20", false},
	}
	for _, tt := range tests {
		if got := c.IsStatic(netip.MustParseAddr(tt.a)); got != tt.want {
			t.Errorf("IsStatic(%s) = %v, want %v", tt.a, got, tt.want)
		}
	}
	off := mustCfg(t, "", "", "fd00::/64")
	if off.Gateway(IPv4).IsValid() || off.IsStatic(netip.MustParseAddr("198.19.0.2")) {
		t.Error("IPv4 is off but answers")
	}
	if _, _, ok := off.StaticRange(IPv4); ok {
		t.Error("StaticRange(IPv4) ok with IPv4 off")
	}
}

func TestStaticRangeSmallestPodCIDR(t *testing.T) {
	c := mustCfg(t, "10.0.0.0/30", "198.18.0.0/29", "")
	f, l, ok := c.StaticRange(IPv4)
	if !ok || f != l || f != netip.MustParseAddr("198.18.0.6") {
		t.Errorf("static = %v - %v", f, l)
	}
	if gw := c.Gateway(IPv4); gw != netip.MustParseAddr("198.18.0.5") {
		t.Errorf("gateway = %v", gw)
	}
}

func TestPodIPv6(t *testing.T) {
	c := mustCfg(t, "", "", "fd00:172:16::/64")
	a, err := c.PodIPv6(netip.MustParseAddr("fd42::1:2"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.TunnelIPv6.Contains(a) {
		t.Errorf("%s is outside %s", a, c.TunnelIPv6)
	}
	again, _ := c.PodIPv6(netip.MustParseAddr("fd42::1:2"))
	if again != a {
		t.Errorf("not deterministic: %s != %s", again, a)
	}
	// Pin the hash so the scheme cannot drift: gateway and pods of two releases
	// have to agree.
	if want := netip.MustParseAddr("fd00:172:16:0:630d:5286:b616:8d2"); a != want {
		t.Errorf("PodIPv6(fd42::1:2) = %s, want %s", a, want)
	}
	// The zone is not part of the identity.
	z, _ := c.PodIPv6(netip.MustParseAddr("fe80::1%eth0"))
	n, _ := c.PodIPv6(netip.MustParseAddr("fe80::1"))
	if z != n {
		t.Errorf("zone changed the address: %s != %s", z, n)
	}
	if _, err := (Config{}).PodIPv6(netip.MustParseAddr("fd42::1")); err == nil {
		t.Error("PodIPv6 with the tunnel off succeeded")
	}
	if _, err := c.PodIPv6(netip.Addr{}); err == nil {
		t.Error("PodIPv6 of the zero Addr succeeded")
	}
	// An IPv4 pod IP of a single-stack IPv4 cluster hashes its mapped form.
	v4a, _ := c.PodIPv6(netip.MustParseAddr("10.42.0.5"))
	v4b, _ := c.PodIPv6(netip.MustParseAddr("::ffff:10.42.0.5"))
	if v4a != v4b {
		t.Errorf("mapped form differs: %s != %s", v4a, v4b)
	}
}

func TestPodIPv6InjectiveAndAvoidsReserved(t *testing.T) {
	c := mustCfg(t, "", "", "fd00:172:16::/64")
	seen := map[netip.Addr]netip.Addr{}
	base := netip.MustParseAddr("fd42::")
	a := base
	for i := 0; i < 20000; i++ {
		got, err := c.PodIPv6(a)
		if err != nil {
			t.Fatal(err)
		}
		if prev, dup := seen[got]; dup {
			t.Fatalf("%s and %s both map to %s", prev, a, got)
		}
		seen[got] = a
		b := got.As16()
		if b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 {
			t.Fatalf("%s maps into the reserved range: %s", a, got)
		}
		if c.IsStatic(got) || got == c.Gateway(IPv6) {
			t.Fatalf("%s maps onto a static or gateway address: %s", a, got)
		}
		a = a.Next()
	}
}

func TestHostPartRehashes(t *testing.T) {
	// Digest of a pod IP whose first 64 bits fall below 0x10000 is not known, so the
	// rehash is exercised through the helper with a controlled first digest.
	first := [32]byte{7: 0x05}
	got := hostPart(first, func(d [32]byte) [32]byte { return sha256.Sum256(d[:]) })
	want := binary.BigEndian.Uint64(func() []byte { s := sha256.Sum256(first[:]); return s[:8] }())
	if got != want {
		t.Errorf("hostPart = %#x, want the first 64 bits of the rehash %#x", got, want)
	}
	if got <= maxReservedSuffix {
		t.Errorf("hostPart = %#x is reserved", got)
	}
	// A digest that is already outside the reserved range is used as is.
	ok := [32]byte{0: 0x01}
	if got := hostPart(ok, func(d [32]byte) [32]byte { t.Fatal("rehashed a usable digest"); return d }); got != 0x0100000000000000 {
		t.Errorf("hostPart = %#x", got)
	}
}

func TestPodDispatch(t *testing.T) {
	c := mustCfg(t, "10.42.0.0/16", "198.18.0.0/15", "fd00::/64")
	if got, err := c.Pod(netip.MustParseAddr("10.42.0.9"), IPv4); err != nil || got != netip.MustParseAddr("198.18.0.9") {
		t.Errorf("Pod v4 = %v, %v", got, err)
	}
	if got, err := c.Pod(netip.MustParseAddr("10.42.0.9"), IPv6); err != nil || !c.TunnelIPv6.Contains(got) {
		t.Errorf("Pod v6 = %v, %v", got, err)
	}
	if _, err := c.Pod(netip.MustParseAddr("10.42.0.9"), 0); err == nil {
		t.Error("Pod with an invalid family succeeded")
	}
}
