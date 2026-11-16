// SPDX-License-Identifier: GPL-3.0-only

package iptun

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/vishvananda/netns"

	"github.com/Ruakij/podexit/internal/tunnel"
)

func newTest(t *testing.T, name string, h host) *Driver {
	t.Helper()
	d, err := New(name, netns.None())
	if err != nil {
		t.Fatal(err)
	}
	d.host = h
	return d
}

func fakeHost(release string, modules ...string) host {
	return host{
		hasModule: func(m string) bool {
			for _, x := range modules {
				if x == m {
					return true
				}
			}
			return false
		},
		release: func() (string, error) { return release, nil },
	}
}

func TestRegistered(t *testing.T) {
	for _, n := range []string{tunnel.FOU, tunnel.GUE, tunnel.IPIP} {
		d, err := tunnel.New(n)
		if err != nil || d == nil {
			t.Errorf("driver %s is not registered: %v", n, err)
		}
	}
}

func TestNewRejectsOtherNames(t *testing.T) {
	if _, err := New(tunnel.VXLAN, netns.None()); err == nil {
		t.Error("New(vxlan) succeeded")
	}
}

func TestOverheadMatchesTable(t *testing.T) {
	for _, n := range []string{tunnel.FOU, tunnel.GUE, tunnel.IPIP} {
		d := newTest(t, n, realHost())
		for _, f := range []tunnel.Family{tunnel.IPv4, tunnel.IPv6} {
			want, _ := tunnel.OverheadOf(n, f)
			if got := d.Overhead(f); got != want {
				t.Errorf("%s Overhead(%s) = %d, want %d", n, f, got, want)
			}
		}
	}
}

func TestGatewayName(t *testing.T) {
	a := netip.MustParseAddr("10.42.3.17")
	b := netip.MustParseAddr("fd42:0:0:3::17")
	seen := map[string]bool{}
	for _, ip := range []netip.Addr{a, b} {
		for _, tag := range []byte{tagIPv4, tagIPv6, tagBoth} {
			n := gatewayName(tag, ip)
			if len(n) > 15 {
				t.Errorf("%s has %d characters, the kernel limit is 15", n, len(n))
			}
			if !gatewayNameRE.MatchString(n) {
				t.Errorf("%s does not match the name pattern", n)
			}
			if seen[n] {
				t.Errorf("%s is not unique", n)
			}
			seen[n] = true
		}
	}
	if gatewayName(tagIPv4, a) != gatewayName(tagIPv4, netip.MustParseAddr(a.String())) {
		t.Error("name is not deterministic")
	}
	if gatewayName(tagIPv4, a) != gatewayName(tagIPv4, netip.AddrFrom16(a.As16())) {
		t.Error("an IPv4-mapped address names another device")
	}
}

func TestClientName(t *testing.T) {
	for tag, want := range map[byte]string{tagIPv4: ClientDeviceIPv4, tagIPv6: ClientDeviceIPv6, tagBoth: ClientDeviceBoth} {
		if got := clientName(tag); got != want {
			t.Errorf("clientName(%c) = %s, want %s", tag, got, want)
		}
	}
}

func TestPlans(t *testing.T) {
	cfg := tunnel.Config{FOUPortIPv4: 5555, FOUPortIPv6: 5556, GUEPort: 5557}
	tests := []struct {
		driver     string
		outer      tunnel.Family
		v4, v6     bool
		want       string
		wantErrSub string
	}{
		{tunnel.FOU, tunnel.IPv4, true, true, "4:ipip:5555 6:sit:5556", ""},
		{tunnel.FOU, tunnel.IPv4, false, true, "6:sit:5556", ""},
		{tunnel.FOU, tunnel.IPv6, true, false, "4:ip6tnl:5555", ""},
		{tunnel.FOU, tunnel.IPv6, false, true, "6:ip6tnl:5556", ""},
		{tunnel.FOU, tunnel.IPv6, true, true, "", "gue"},
		{tunnel.GUE, tunnel.IPv4, true, true, "4:ipip:5557 6:sit:5557", ""},
		{tunnel.GUE, tunnel.IPv6, true, true, "a:ip6tnl:5557", ""},
		{tunnel.IPIP, tunnel.IPv4, true, true, "4:ipip:0 6:sit:0", ""},
		{tunnel.IPIP, tunnel.IPv6, true, true, "a:ip6tnl:0", ""},
		{tunnel.IPIP, tunnel.IPv6, false, false, "", "no tunnel address"},
	}
	for _, tt := range tests {
		d := newTest(t, tt.driver, realHost())
		d.cfg = cfg
		got, err := d.plans(tt.outer, tt.v4, tt.v6)
		if tt.wantErrSub != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantErrSub) {
				t.Errorf("%s outer %s v4=%v v6=%v: err = %v, want %q", tt.driver, tt.outer, tt.v4, tt.v6, err, tt.wantErrSub)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s outer %s: %v", tt.driver, tt.outer, err)
			continue
		}
		var parts []string
		for _, p := range got {
			parts = append(parts, string(p.tag)+":"+p.typ+":"+strconv.Itoa(int(p.dport)))
		}
		if s := strings.Join(parts, " "); s != tt.want {
			t.Errorf("%s outer %s v4=%v v6=%v: plans %q, want %q", tt.driver, tt.outer, tt.v4, tt.v6, s, tt.want)
		}
	}
}

func TestPeerDevices(t *testing.T) {
	cfg := tunnel.Config{FOUPortIPv4: 5555, FOUPortIPv6: 5556, GUEPort: 5557}
	v4, v6 := netip.MustParseAddr("198.18.0.5"), netip.MustParseAddr("fdc5:1a3e:9b07::5")
	pod4, pod6 := netip.MustParseAddr("10.42.0.5"), netip.MustParseAddr("fd42::5")
	tests := []struct {
		driver string
		peer   tunnel.Peer
		want4  string
		want6  string
	}{
		{tunnel.FOU, tunnel.Peer{PodIP: pod4, IPv4: v4, IPv6: v6}, gatewayName(tagIPv4, pod4), gatewayName(tagIPv6, pod4)},
		{tunnel.FOU, tunnel.Peer{PodIP: pod4, IPv6: v6}, "", gatewayName(tagIPv6, pod4)},
		{tunnel.GUE, tunnel.Peer{PodIP: pod6, IPv4: v4, IPv6: v6}, gatewayName(tagBoth, pod6), gatewayName(tagBoth, pod6)},
	}
	for _, tt := range tests {
		d := newTest(t, tt.driver, realHost())
		d.cfg = cfg
		d4, d6 := d.PeerDevices(tt.peer)
		if d4 != tt.want4 || d6 != tt.want6 {
			t.Errorf("%s %+v: devices %q %q, want %q %q", tt.driver, tt.peer, d4, d6, tt.want4, tt.want6)
		}
	}
}

func TestPlansNeedPorts(t *testing.T) {
	d := newTest(t, tunnel.GUE, realHost())
	if _, err := d.plans(tunnel.IPv4, true, true); err == nil {
		t.Error("a GUE plan without a port succeeded")
	}
}

func TestRxPorts(t *testing.T) {
	d := newTest(t, tunnel.FOU, realHost())
	d.cfg = tunnel.Config{FOUPortIPv4: 5555, FOUPortIPv6: 5556}
	got, err := d.rxPorts(tunnel.IPv6, true, true)
	if err != nil || len(got) != 2 || got[0].proto != 4 || got[1].proto != 41 || got[0].af == 0 {
		t.Errorf("rxPorts = %+v, %v", got, err)
	}
	if got, _ := newTest(t, tunnel.IPIP, realHost()).rxPorts(tunnel.IPv4, true, true); len(got) != 0 {
		t.Errorf("ipip has receive ports: %+v", got)
	}
}

func TestCheck(t *testing.T) {
	v4 := tunnel.Config{OuterFamily: tunnel.IPv4, Families: []tunnel.Family{tunnel.IPv4, tunnel.IPv6}}
	v6 := tunnel.Config{OuterFamily: tunnel.IPv6, Families: []tunnel.Family{tunnel.IPv4}}
	v6both := tunnel.Config{OuterFamily: tunnel.IPv6, Families: []tunnel.Family{tunnel.IPv4, tunnel.IPv6}}
	tests := []struct {
		name    string
		driver  string
		cfg     tunnel.Config
		host    host
		wantErr string
	}{
		{"fou ok", tunnel.FOU, v4, fakeHost("6.12.118", "fou"), ""},
		{"fou missing module", tunnel.FOU, v4, fakeHost("6.12.118"), "fou"},
		{"fou outer v6 needs fou6", tunnel.FOU, v6, fakeHost("6.12.118", "fou"), "fou6"},
		{"fou outer v6 ok", tunnel.FOU, v6, fakeHost("6.12.118", "fou", "fou6"), ""},
		{"fou outer v6 both families", tunnel.FOU, v6both, fakeHost("6.12.118", "fou", "fou6"), "gue"},
		{"gue outer v6 both families", tunnel.GUE, v6both, fakeHost("6.12.118", "fou", "fou6"), ""},
		{"gue missing module", tunnel.GUE, v4, fakeHost("6.12.118"), "fou"},
		{"ipip needs no module", tunnel.IPIP, v4, fakeHost("6.12.118"), ""},
		{"kernel 25", tunnel.FOU, v4, fakeHost("7.0.14-25-pve", "fou"), "7.0.14-25-pve"},
		{"kernel 26", tunnel.GUE, v4, fakeHost("7.0.14-26-pve", "fou"), "7.0.14-26-pve"},
		{"ipip kernel 26", tunnel.IPIP, v4, fakeHost("7.0.14-26-pve"), "7.0.14-26-pve"},
		{"kernel 28", tunnel.FOU, v4, fakeHost("7.0.14-28-pve", "fou"), ""},
		{"no families", tunnel.FOU, tunnel.Config{OuterFamily: tunnel.IPv4}, fakeHost("6.12", "fou"), "no inner family"},
	}
	for _, tt := range tests {
		err := newTest(t, tt.driver, tt.host).Check(tt.cfg)
		switch {
		case tt.wantErr == "" && err != nil:
			t.Errorf("%s: %v", tt.name, err)
		case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
			t.Errorf("%s: err = %v, want it to contain %q", tt.name, err, tt.wantErr)
		}
	}
	d := newTest(t, tunnel.FOU, host{hasModule: func(string) bool { return true }, release: func() (string, error) { return "", errors.New("boom") }})
	if err := d.Check(v4); err == nil {
		t.Error("an unreadable kernel release passed")
	}
}

func TestPortsBeforeSetup(t *testing.T) {
	if got := newTest(t, tunnel.FOU, realHost()).Ports(); got != nil {
		t.Errorf("Ports before setup = %v", got)
	}
}

func TestPeerBeforeSetup(t *testing.T) {
	d := newTest(t, tunnel.FOU, realHost())
	if err := d.AddPeer(tunnel.Peer{PodIP: netip.MustParseAddr("10.0.0.1")}); err == nil {
		t.Error("AddPeer before SetupGateway succeeded")
	}
}
