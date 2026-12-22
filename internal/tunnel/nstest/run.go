// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package nstest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/nlutil"
)

// Tunnel addresses of the laboratory.
var (
	gwTunnel4   = netip.MustParseAddr("198.19.0.1")
	gwTunnel6   = netip.MustParseAddr("fd98::1")
	cliTunnel4  = netip.MustParseAddr("198.18.0.2")
	cliTunnel6  = netip.MustParseAddr("fd98::2")
	pod2Tunnel4 = netip.MustParseAddr("198.18.0.50")
	pod2Tunnel6 = netip.MustParseAddr("fd98::50")
	pod2IP4     = netip.MustParseAddr("10.199.0.50")
	pod2IP6     = netip.MustParseAddr("fd99::50")
)

const echoPort = 7777

// Case is one driver with one outer family and one set of inner families.
type Case struct {
	Driver   string
	Outer    tunnel.Family
	Families []tunnel.Family
}

func (c Case) String() string {
	var fs []string
	for _, f := range c.Families {
		fs = append(fs, f.String())
	}
	return fmt.Sprintf("%s/outer-%s/inner-%s", c.Driver, c.Outer, strings.Join(fs, "+"))
}

// Factory returns a driver that works in the namespace ns.
type Factory func(ns netns.NsHandle) (tunnel.Driver, error)

// Hooks are what only the driver package knows.
type Hooks struct {
	// Leftovers lists what is left of the peers in the namespace, empty if nothing.
	Leftovers func(h *netlink.Handle) []string
}

func peerOf(c Case, pod netip.Addr, v4, v6 netip.Addr) tunnel.Peer {
	p := tunnel.Peer{PodIP: pod}
	if slices.Contains(c.Families, tunnel.IPv4) {
		p.IPv4 = v4
	}
	if slices.Contains(c.Families, tunnel.IPv6) {
		p.IPv6 = v6
	}
	return p
}

func snapshot(t testing.TB, n *NS) map[string]int {
	t.Helper()
	links, err := nlutil.Dump(n.H.LinkList)
	must(t, "list links", err)
	m := map[string]int{}
	for _, l := range links {
		m[l.Attrs().Name] = l.Attrs().Index
	}
	return m
}

// Run builds the tunnel of c between a gateway and a client namespace and checks
// the contract of tunnel.Driver against the kernel.
func Run(t *testing.T, c Case, newDriver Factory, hooks Hooks) {
	lab := NewLab(t)
	v4 := c.Outer == tunnel.IPv4
	gwPod, cliPod, fgnPod := lab.Pod(lab.G, v4), lab.Pod(lab.C, v4), lab.Pod(lab.X, v4)
	pod2 := pod2IP6
	if v4 {
		pod2 = pod2IP4
	}

	driver := func(n *NS) tunnel.Driver {
		t.Helper()
		d, err := newDriver(n.Fd)
		must(t, "new driver", err)
		if c, ok := d.(io.Closer); ok {
			t.Cleanup(func() { c.Close() })
		}
		return d
	}
	gw, cl := driver(lab.G), driver(lab.C)

	over := gw.Overhead(c.Outer)
	cfg := tunnel.Config{
		OuterFamily: c.Outer, Families: c.Families,
		FOUPortIPv4: tunnel.DefaultFOUPortIPv4, FOUPortIPv6: tunnel.DefaultFOUPortIPv6,
		GUEPort: tunnel.DefaultGUEPort, VXLANPort: tunnel.DefaultVXLANPort, VXLANID: tunnel.DefaultVXLANID,
	}
	mtu := LinkMTU - over
	if want, _ := tunnel.OverheadOf(c.Driver, c.Outer); over != want {
		t.Fatalf("Overhead = %d, OverheadOf = %d", over, want)
	}
	must(t, "Check", gw.Check(cfg))

	self := peerOf(c, gwPod, gwTunnel4, gwTunnel6)
	peer := peerOf(c, cliPod, cliTunnel4, cliTunnel6)
	peer2 := peerOf(c, pod2, pod2Tunnel4, pod2Tunnel6)
	clientSelf := peerOf(c, cliPod, cliTunnel4, cliTunnel6)

	setup := func(gw, cl tunnel.Driver) {
		t.Helper()
		must(t, "SetupGateway", gw.SetupGateway(tunnel.GatewayConfig{Config: cfg, Self: self, MTU: mtu}))
		must(t, "AddPeer", gw.AddPeer(peer))
		must(t, "AddPeer", gw.AddPeer(peer2))
		must(t, "SetupClient", cl.SetupClient(tunnel.ClientConfig{Config: cfg, Self: clientSelf, MTU: mtu}, self))
		must(t, "SetupClient again", cl.SetupClient(tunnel.ClientConfig{Config: cfg, Self: clientSelf, MTU: mtu}, self))
	}
	setup(gw, cl)

	if got, want := gw.Ports(), tunnel.PortsFor(c.Driver, cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("Ports = %v, want %v", got, want)
	}
	namer, ok := cl.(tunnel.ClientDeviceNamer)
	if !ok {
		t.Fatalf("driver has no ClientDevice")
	}
	for _, f := range c.Families {
		dev := namer.ClientDevice(f)
		if dev == "" || len(dev) > 15 {
			t.Fatalf("ClientDevice(%s) = %q", f, dev)
		}
		l, err := lab.C.H.LinkByName(dev)
		must(t, "client device "+dev, err)
		gwT := gwTunnel4
		if f == tunnel.IPv6 {
			gwT = gwTunnel6
		}
		bits := gwT.BitLen()
		must(t, "client route", lab.C.H.RouteReplace(&netlink.Route{
			LinkIndex: l.Attrs().Index, Scope: netlink.SCOPE_LINK,
			Dst: &net.IPNet{IP: gwT.AsSlice(), Mask: net.CIDRMask(bits, bits)},
		}))
	}

	gwEcho := map[tunnel.Family]*Echo{}
	clEcho := map[tunnel.Family]*Echo{}
	pairs := map[tunnel.Family][2]netip.Addr{
		tunnel.IPv4: {gwTunnel4, cliTunnel4},
		tunnel.IPv6: {gwTunnel6, cliTunnel6},
	}
	hdr := map[tunnel.Family]int{tunnel.IPv4: 28, tunnel.IPv6: 48}
	for _, f := range c.Families {
		gwEcho[f] = lab.G.StartEcho(t, pairs[f][0], echoPort)
		clEcho[f] = lab.C.StartEcho(t, pairs[f][1], echoPort)
	}

	traffic := func(t *testing.T) {
		t.Helper()
		for _, f := range c.Families {
			gwT, clT := pairs[f][0], pairs[f][1]
			size := mtu - hdr[f]
			for _, dir := range []struct {
				name     string
				from     *NS
				src, dst netip.Addr
			}{{"client to gateway", lab.C, clT, gwT}, {"gateway to client", lab.G, gwT, clT}} {
				if err := dir.from.Probe(t, dir.src, dir.dst, echoPort, 32); err != nil {
					t.Errorf("%s inner %s small: %v", dir.name, f, err)
					continue
				}
				if err := dir.from.Probe(t, dir.src, dir.dst, echoPort, size); err != nil {
					t.Errorf("%s inner %s at the full MTU %d with DF: %v", dir.name, f, mtu, err)
				}
				if err := dir.from.Probe(t, dir.src, dir.dst, echoPort, size+1); !errors.Is(err, unix.EMSGSIZE) {
					t.Errorf("%s inner %s one byte over the MTU: %v, want EMSGSIZE", dir.name, f, err)
				}
			}
		}
	}
	t.Run("traffic", traffic)

	t.Run("injection", func(t *testing.T) {
		for _, f := range c.Families {
			send := func(from *NS, outerSrc netip.Addr, marker string) {
				inner := InnerUDP(pairs[f][1], pairs[f][0], 4000, echoPort, []byte(marker))
				proto, port, body := wrap(t, c, lab, f, inner)
				if proto == 0 {
					from.SendUDP(t, outerSrc, gwPod, port, body)
				} else {
					from.SendIPProto(t, outerSrc, gwPod, proto, body)
				}
			}
			legit, forged := "legit-"+f.String(), "forged-"+f.String()
			send(lab.C, cliPod, legit)
			waitCount(t, gwEcho[f], legit, 1)
			send(lab.X, fgnPod, forged)
			time.Sleep(500 * time.Millisecond)
			n := gwEcho[f].Count(forged)
			switch {
			case c.Driver == tunnel.VXLAN && n > 0:
				t.Logf("vxlan delivers a foreign outer source on inner %s: the nft input check has to drop it", f)
			case n > 0:
				t.Errorf("inner %s packet from foreign source %s was delivered", f, fgnPod)
			}
			if c.Driver != tunnel.VXLAN && n == 0 {
				t.Logf("inner %s packet from foreign source dropped", f)
			}
		}
	})

	t.Run("peers", func(t *testing.T) {
		got, err := gw.Peers()
		must(t, "Peers", err)
		if want := []tunnel.Peer{peer, peer2}; !reflect.DeepEqual(got, want) {
			t.Errorf("Peers = %v, want %v", got, want)
		}
		// A second driver on the same namespace adopts what the first left.
		before := [2]map[string]int{snapshot(t, lab.G), snapshot(t, lab.C)}
		gw2, cl2 := driver(lab.G), driver(lab.C)
		setup(gw2, cl2)
		after := [2]map[string]int{snapshot(t, lab.G), snapshot(t, lab.C)}
		if !reflect.DeepEqual(before, after) {
			t.Errorf("rerun changed the devices: %v -> %v", before, after)
		}
		got, err = gw2.Peers()
		must(t, "Peers", err)
		if want := []tunnel.Peer{peer, peer2}; !reflect.DeepEqual(got, want) {
			t.Errorf("Peers after rerun = %v, want %v", got, want)
		}
		traffic(t)
	})

	t.Run("remove", func(t *testing.T) {
		must(t, "RemovePeer", gw.RemovePeer(peer2))
		must(t, "RemovePeer again", gw.RemovePeer(peer2))
		got, err := gw.Peers()
		must(t, "Peers", err)
		if want := []tunnel.Peer{peer}; !reflect.DeepEqual(got, want) {
			t.Errorf("Peers after removal = %v, want %v", got, want)
		}
		must(t, "RemovePeer", gw.RemovePeer(peer))
		got, err = gw.Peers()
		must(t, "Peers", err)
		if len(got) != 0 {
			t.Errorf("Peers after removing all = %v", got)
		}
		if hooks.Leftovers != nil {
			if left := hooks.Leftovers(lab.G.H); len(left) != 0 {
				t.Errorf("left after removing all peers: %v", left)
			}
		}
		if err := lab.C.Probe(t, cliTunnel4, gwTunnel4, echoPort, 32); err == nil && slices.Contains(c.Families, tunnel.IPv4) {
			t.Errorf("the tunnel still carries traffic after the peer was removed")
		}
	})
}

func waitCount(t testing.TB, e *Echo, marker string, want int) {
	t.Helper()
	for range 40 {
		if e.Count(marker) >= want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("payload %q from the legitimate peer did not arrive, the injection method is broken", marker)
}

// wrap puts an inner packet into the outer encapsulation of the driver. proto is
// the IP protocol for a raw packet, 0 for a UDP datagram to port.
func wrap(t testing.TB, c Case, lab *Lab, f tunnel.Family, inner []byte) (proto int, port uint16, body []byte) {
	innerProto := unix.IPPROTO_IPIP
	if f == tunnel.IPv6 {
		innerProto = unix.IPPROTO_IPV6
	}
	switch c.Driver {
	case tunnel.FOU:
		port = tunnel.DefaultFOUPortIPv4
		if f == tunnel.IPv6 {
			port = tunnel.DefaultFOUPortIPv6
		}
		return 0, port, inner
	case tunnel.GUE:
		return 0, tunnel.DefaultGUEPort, append([]byte{0, byte(innerProto), 0, 0}, inner...)
	case tunnel.IPIP:
		return innerProto, 0, inner
	case tunnel.VXLAN:
		links, err := nlutil.Dump(lab.G.H.LinkList)
		must(t, "list links", err)
		var mac net.HardwareAddr
		for _, l := range links {
			if _, ok := l.(*netlink.Vxlan); ok {
				mac = l.Attrs().HardwareAddr
			}
		}
		if mac == nil {
			t.Fatal("no vxlan device on the gateway")
		}
		hdr := make([]byte, 8)
		hdr[0] = 0x08
		binary.BigEndian.PutUint32(hdr[4:], uint32(tunnel.DefaultVXLANID)<<8)
		etype := uint16(unix.ETH_P_IP)
		if f == tunnel.IPv6 {
			etype = unix.ETH_P_IPV6
		}
		frame := append(append([]byte{}, mac...), 0x02, 0, 0, 0, 0, 0x99)
		frame = binary.BigEndian.AppendUint16(frame, etype)
		return 0, tunnel.DefaultVXLANPort, append(append(hdr, frame...), inner...)
	}
	t.Fatalf("unknown driver %s", c.Driver)
	return 0, 0, nil
}
