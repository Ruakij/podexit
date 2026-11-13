// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package iptun_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/iptun"
	"github.com/Ruakij/podexit/internal/tunnel/nstest"
)

var (
	v4   = []tunnel.Family{tunnel.IPv4}
	v6   = []tunnel.Family{tunnel.IPv6}
	both = []tunnel.Family{tunnel.IPv4, tunnel.IPv6}
)

func TestNetns(t *testing.T) {
	cases := []nstest.Case{
		{Driver: tunnel.FOU, Outer: tunnel.IPv4, Families: both},
		{Driver: tunnel.FOU, Outer: tunnel.IPv6, Families: v4},
		{Driver: tunnel.FOU, Outer: tunnel.IPv6, Families: v6},
		{Driver: tunnel.GUE, Outer: tunnel.IPv4, Families: both},
		{Driver: tunnel.GUE, Outer: tunnel.IPv6, Families: both},
		{Driver: tunnel.IPIP, Outer: tunnel.IPv4, Families: both},
		{Driver: tunnel.IPIP, Outer: tunnel.IPv6, Families: both},
	}
	for _, c := range cases {
		t.Run(c.String(), func(t *testing.T) {
			nstest.Run(t, c, func(ns netns.NsHandle) (tunnel.Driver, error) {
				return iptun.New(c.Driver, ns)
			}, nstest.Hooks{Leftovers: leftovers})
		})
	}
}

// leftovers lists the peer devices of the gateway.
func leftovers(h *netlink.Handle) []string {
	links, err := h.LinkList()
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for _, l := range links {
		if strings.HasPrefix(l.Attrs().Name, "pe") {
			out = append(out, l.Attrs().Name)
		}
	}
	return out
}

// TestFOUOuterIPv6BothFamilies checks that the structural limit holds at the
// device level as well.
func TestFOUOuterIPv6BothFamilies(t *testing.T) {
	lab := nstest.NewLab(t)
	d, err := iptun.New(tunnel.FOU, lab.G.Fd)
	if err != nil {
		t.Fatal(err)
	}
	cfg := tunnel.Config{
		OuterFamily: tunnel.IPv6, Families: both,
		FOUPortIPv4: tunnel.DefaultFOUPortIPv4, FOUPortIPv6: tunnel.DefaultFOUPortIPv6,
	}
	if err := d.Check(cfg); err == nil || !strings.Contains(err.Error(), "gue") {
		t.Errorf("Check = %v, want an error that names gue", err)
	}
	self := tunnel.Peer{PodIP: nstest.GatewayPod6}
	if err := d.SetupGateway(tunnel.GatewayConfig{Config: cfg, Self: self, MTU: 1400}); err != nil {
		t.Fatal(err)
	}
	peer := tunnel.Peer{
		PodIP: nstest.ClientPod6,
		IPv4:  netip.MustParseAddr("198.18.0.2"),
		IPv6:  netip.MustParseAddr("fd98::2"),
	}
	if err := d.AddPeer(peer); err == nil {
		t.Error("AddPeer with both families over outer IPv6 succeeded")
	}
}
