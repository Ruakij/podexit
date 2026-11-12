// SPDX-License-Identifier: GPL-3.0-only

package vxlan

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netns"

	"github.com/Ruakij/podexit/internal/tunnel"
)

func TestRegistered(t *testing.T) {
	if d, err := tunnel.New(tunnel.VXLAN); err != nil || d == nil {
		t.Errorf("vxlan is not registered: %v", err)
	}
}

func TestMAC(t *testing.T) {
	v4 := tunnel.Peer{IPv4: netip.MustParseAddr("198.18.3.17"), IPv6: netip.MustParseAddr("fd98::1")}
	if got := MAC(v4).String(); got != "02:00:c6:12:03:11" {
		t.Errorf("MAC of an IPv4 peer = %s", got)
	}
	// The IPv4 address decides, so a peer keeps its MAC when the IPv6 address differs.
	same := tunnel.Peer{IPv4: v4.IPv4}
	if MAC(same).String() != MAC(v4).String() {
		t.Error("the IPv6 address changed an IPv4 based MAC")
	}
	a := tunnel.Peer{IPv6: netip.MustParseAddr("fd98::1")}
	b := tunnel.Peer{IPv6: netip.MustParseAddr("fd98::2")}
	if MAC(a).String() == MAC(b).String() {
		t.Error("two IPv6 peers share a MAC")
	}
	if MAC(a).String() != MAC(tunnel.Peer{IPv6: a.IPv6}).String() {
		t.Error("the MAC of an IPv6 peer is not deterministic")
	}
	for _, m := range []string{MAC(v4).String(), MAC(a).String()} {
		first := m[:2]
		if first != "02" && first != "06" {
			t.Errorf("MAC %s is not locally administered unicast", m)
		}
	}
}

func TestOverheadMatchesTable(t *testing.T) {
	d, _ := New(netns.None())
	for _, f := range []tunnel.Family{tunnel.IPv4, tunnel.IPv6} {
		want, _ := tunnel.OverheadOf(tunnel.VXLAN, f)
		if got := d.Overhead(f); got != want {
			t.Errorf("Overhead(%s) = %d, want %d", f, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	d, _ := New(netns.None())
	ok := tunnel.Config{OuterFamily: tunnel.IPv6, Families: []tunnel.Family{tunnel.IPv4, tunnel.IPv6}, VXLANPort: 4789}
	if err := d.Check(ok); err != nil {
		t.Errorf("both families over outer IPv6: %v", err)
	}
	for name, cfg := range map[string]tunnel.Config{
		"no families": {OuterFamily: tunnel.IPv4, VXLANPort: 4789},
		"no port":     {OuterFamily: tunnel.IPv4, Families: []tunnel.Family{tunnel.IPv4}},
	} {
		if err := d.Check(cfg); err == nil {
			t.Errorf("%s passed", name)
		}
	}
}

func TestBeforeSetup(t *testing.T) {
	d, _ := New(netns.None())
	if d.Ports() != nil || d.ClientDevice(tunnel.IPv4) != "" {
		t.Error("Ports or ClientDevice answer before setup")
	}
	err := d.AddPeer(tunnel.Peer{PodIP: netip.MustParseAddr("10.0.0.1")})
	if err == nil || !strings.Contains(err.Error(), "SetupGateway") {
		t.Errorf("AddPeer before SetupGateway: %v", err)
	}
}
