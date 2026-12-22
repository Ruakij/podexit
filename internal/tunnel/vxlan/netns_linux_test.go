// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package vxlan_test

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/nstest"
	"github.com/Ruakij/podexit/internal/tunnel/vxlan"
)

func TestNetns(t *testing.T) {
	both := []tunnel.Family{tunnel.IPv4, tunnel.IPv6}
	for _, outer := range []tunnel.Family{tunnel.IPv4, tunnel.IPv6} {
		c := nstest.Case{Driver: tunnel.VXLAN, Outer: outer, Families: both}
		t.Run(c.String(), func(t *testing.T) {
			nstest.Run(t, c, func(ns netns.NsHandle) (tunnel.Driver, error) {
				return vxlan.New(ns)
			}, nstest.Hooks{Leftovers: leftovers})
		})
	}
}

// leftovers lists the forwarding, neighbour and host route entries of peers on
// the gateway device.
func leftovers(h *netlink.Handle) []string {
	l, err := h.LinkByName(vxlan.GatewayDevice)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for _, fam := range []int{unix.AF_BRIDGE, unix.AF_INET, unix.AF_INET6} {
		ns, err := h.NeighList(l.Attrs().Index, fam)
		if err != nil {
			return []string{err.Error()}
		}
		for _, n := range ns {
			if n.State&netlink.NUD_PERMANENT != 0 && n.IP != nil {
				out = append(out, fmt.Sprintf("neighbour family %d %s %s", fam, n.IP, n.HardwareAddr))
			}
		}
	}
	return out
}

func TestAddPeerWithoutDevice(t *testing.T) {
	lab := nstest.NewLab(t)
	d, err := vxlan.New(lab.G.Fd)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	cfg := tunnel.Config{
		OuterFamily: tunnel.IPv4, Families: []tunnel.Family{tunnel.IPv4},
		VXLANPort: 4790, VXLANID: 7,
	}
	self := tunnel.Peer{PodIP: nstest.GatewayPod4, IPv4: netip.MustParseAddr("198.19.0.1")}
	if err := d.SetupGateway(tunnel.GatewayConfig{Config: cfg, Self: self, MTU: 1450}); err != nil {
		t.Fatal(err)
	}
	l, err := lab.G.H.LinkByName(vxlan.GatewayDevice)
	if err != nil {
		t.Fatal(err)
	}
	if err := lab.G.H.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	err = d.AddPeer(tunnel.Peer{PodIP: nstest.ClientPod4, IPv4: netip.MustParseAddr("198.18.0.2")})
	if !errors.Is(err, tunnel.ErrNoDevice) {
		t.Errorf("AddPeer = %v, want tunnel.ErrNoDevice", err)
	}
}

// TestDeviceIsStatic reads the device back: no learning, the given VNI and port,
// and no all-zero forwarding entry, which would make unknown MACs flood.
func TestDeviceIsStatic(t *testing.T) {
	lab := nstest.NewLab(t)
	d, err := vxlan.New(lab.G.Fd)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	cfg := tunnel.Config{
		OuterFamily: tunnel.IPv4, Families: []tunnel.Family{tunnel.IPv4},
		VXLANPort: 4790, VXLANID: 7,
	}
	self := tunnel.Peer{PodIP: nstest.GatewayPod4, IPv4: netip.MustParseAddr("198.19.0.1")}
	if err := d.SetupGateway(tunnel.GatewayConfig{Config: cfg, Self: self, MTU: 1450}); err != nil {
		t.Fatal(err)
	}
	peer := tunnel.Peer{PodIP: nstest.ClientPod4, IPv4: netip.MustParseAddr("198.18.0.2")}
	if err := d.AddPeer(peer); err != nil {
		t.Fatal(err)
	}
	l, err := lab.G.H.LinkByName(vxlan.GatewayDevice)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := l.(*netlink.Vxlan)
	if !ok {
		t.Fatalf("device is %T", l)
	}
	if v.Learning || v.VxlanId != 7 || v.Port != 4790 || v.MTU != 1450 {
		t.Errorf("device: learning=%v vni=%d port=%d mtu=%d", v.Learning, v.VxlanId, v.Port, v.MTU)
	}
	if got, want := v.HardwareAddr.String(), vxlan.MAC(self).String(); got != want {
		t.Errorf("device MAC %s, want %s", got, want)
	}
	fdbs, err := lab.G.H.NeighList(v.Index, unix.AF_BRIDGE)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range fdbs {
		if n.IP != nil && n.HardwareAddr.String() == "00:00:00:00:00:00" {
			t.Errorf("the device has a default forwarding entry to %s", n.IP)
		}
	}
	// A rerun with another MAC for the same pod IP replaces the entry.
	moved := tunnel.Peer{PodIP: peer.PodIP, IPv4: netip.MustParseAddr("198.18.0.9")}
	if err := d.AddPeer(moved); err != nil {
		t.Fatal(err)
	}
	got, err := d.Peers()
	if err != nil || len(got) != 1 || got[0] != moved {
		t.Errorf("Peers after the address changed = %v, %v, want only %v", got, err, moved)
	}
}
