// SPDX-License-Identifier: GPL-3.0-only

package exit

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/Ruakij/podexit/internal/addr"
)

func up() State {
	return State{
		Interface: "wg0", Exists: true, Up: true, MTU: 1420,
		IPv4: FamilyState{HasAddr: true, HasDefault: true},
		IPv6: FamilyState{HasAddr: true, HasDefault: true},
	}
}

func TestReason(t *testing.T) {
	mod := func(f func(*State)) State { s := up(); f(&s); return s }
	cases := []struct {
		name string
		s    State
		f    addr.Family
		want string
	}{
		{"usable v4", up(), addr.IPv4, ""},
		{"usable v6", up(), addr.IPv6, ""},
		{"no v6 default", mod(func(s *State) { s.IPv6.HasDefault = false }), addr.IPv6, "exit wg0 has no IPv6 default route"},
		{"v4 unaffected by v6", mod(func(s *State) { s.IPv6.HasDefault = false }), addr.IPv4, ""},
		{"no v6 address", mod(func(s *State) { s.IPv6.HasAddr = false }), addr.IPv6, "exit wg0 has no IPv6 address"},
		{"no v4 default", mod(func(s *State) { s.IPv4.HasDefault = false }), addr.IPv4, "exit wg0 has no IPv4 default route"},
		{"down", mod(func(s *State) { s.Up = false }), addr.IPv4, "exit wg0 is down"},
		{"gone", State{Interface: "wg0"}, addr.IPv6, "exit wg0 does not exist"},
		{"disable_ipv6", mod(func(s *State) { s.DisableIPv6 = true }), addr.IPv6, "disable_ipv6 is set in the network namespace"},
		{"disable_ipv6 leaves v4", mod(func(s *State) { s.DisableIPv6 = true }), addr.IPv4, ""},
	}
	for _, c := range cases {
		if got := c.s.Reason(c.f); got != c.want {
			t.Errorf("%s: reason %q, want %q", c.name, got, c.want)
		}
		if c.s.Usable(c.f) != (c.want == "") {
			t.Errorf("%s: Usable disagrees with Reason", c.name)
		}
	}
}

func lines(ls []logLine) []string {
	var out []string
	for _, l := range ls {
		p := "info: "
		if l.warn {
			p = "warn: "
		}
		out = append(out, p+l.text)
	}
	return out
}

func TestTransitions(t *testing.T) {
	good := up()
	noV6 := up()
	noV6.IPv6.HasDefault = false
	noV4 := up()
	noV4.IPv4.HasDefault = false
	gone := State{Interface: "wg0"}
	v6addr := up()
	v6addr.IPv6.HasAddr = false

	cases := []struct {
		name     string
		prev     *State
		cur      State
		families []addr.Family
		want     []string
	}{
		{"first snapshot usable", nil, good, nil, nil},
		{"first snapshot without ipv6", nil, noV6, nil,
			[]string{"warn: IPv6 unavailable: exit wg0 has no IPv6 default route, running IPv4 only"}},
		{"ipv6 lost", &good, noV6, nil,
			[]string{"warn: IPv6 unavailable: exit wg0 has no IPv6 default route, running IPv4 only"}},
		{"ipv6 back", &noV6, good, nil,
			[]string{"info: IPv6 available: exit wg0 has an IPv6 address and default route"}},
		{"unchanged", &noV6, noV6, nil, nil},
		{"same availability, other reason", &noV6, v6addr, nil,
			[]string{"warn: IPv6 unavailable: exit wg0 has no IPv6 address, running IPv4 only"}},
		{"ipv4 lost", &good, noV4, nil,
			[]string{"warn: IPv4 unavailable: exit wg0 has no IPv4 default route, running IPv6 only"}},
		{"interface gone", &good, gone, nil, []string{
			"warn: IPv4 unavailable: exit wg0 does not exist",
			"warn: IPv6 unavailable: exit wg0 does not exist",
		}},
		{"interface back with ipv4 only", &gone, noV6, nil, []string{
			"info: IPv4 available: exit wg0 has an IPv4 address and default route",
			"warn: IPv6 unavailable: exit wg0 has no IPv6 default route, running IPv4 only",
		}},
		{"ipv6 off on purpose stays silent", &good, noV6, []addr.Family{addr.IPv4}, nil},
		{"ipv4 lost with ipv6 off on purpose", &good, noV4, []addr.Family{addr.IPv4},
			[]string{"warn: IPv4 unavailable: exit wg0 has no IPv4 default route"}},
	}
	for _, c := range cases {
		got := lines(transitions(c.prev, c.cur, c.families))
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

func TestUsableAddr(t *testing.T) {
	for s, want := range map[string]bool{
		"10.2.0.2":    true,
		"2001:db8::1": true,
		"fd42::5":     true,
		"fe80::1":     false,
		"169.254.1.1": false,
		"127.0.0.1":   false,
		"::1":         false,
		"0.0.0.0":     false,
		"224.0.0.1":   false,
	} {
		if got := usableAddr(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s = %v", s, got)
		}
	}
}
