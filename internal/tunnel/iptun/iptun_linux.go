// SPDX-License-Identifier: GPL-3.0-only

package iptun

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/nlutil"
)

func init() {
	for _, name := range []string{tunnel.FOU, tunnel.GUE, tunnel.IPIP} {
		tunnel.Register(name, func() tunnel.Driver {
			d, err := New(name, netns.None())
			if err != nil {
				panic(err)
			}
			return d
		})
	}
}

// host is what Check reads from the machine, replaceable in unit tests.
type host struct {
	hasModule func(name string) bool
	release   func() (string, error)
}

func realHost() host {
	return host{
		hasModule: func(name string) bool {
			_, err := os.Stat("/sys/module/" + name)
			return err == nil
		},
		release: func() (string, error) {
			var u unix.Utsname
			if err := unix.Uname(&u); err != nil {
				return "", err
			}
			return unix.ByteSliceToString(u.Release[:]), nil
		},
	}
}

// Driver is the fou, gue or ipip driver for one side of one network namespace.
type Driver struct {
	name string
	ns   netns.NsHandle
	h    *netlink.Handle
	host host

	cfg tunnel.Config
	mtu int
	// self is the pod IP and the tunnel addresses of this side.
	self tunnel.Peer
	// gateway is set by SetupGateway, client by SetupClient.
	gateway, client bool
	// clientDev maps an inner family to the client device name.
	clientDev map[tunnel.Family]string
}

var (
	_ tunnel.Driver            = (*Driver)(nil)
	_ tunnel.ClientDeviceNamer = (*Driver)(nil)
	_ tunnel.PeerDeviceNamer   = (*Driver)(nil)
)

// New returns the driver called name (fou, gue or ipip) working in the network
// namespace ns. netns.None() means the namespace of the process. The netlink
// sockets open on first use, Close releases them.
func New(name string, ns netns.NsHandle) (*Driver, error) {
	switch name {
	case tunnel.FOU, tunnel.GUE, tunnel.IPIP:
	default:
		return nil, fmt.Errorf("tunnel driver %q is not an ip tunnel driver", name)
	}
	return &Driver{name: name, ns: ns, host: realHost(), clientDev: map[tunnel.Family]string{}}, nil
}

func (d *Driver) handle() (*netlink.Handle, error) {
	if d.h == nil {
		h, err := netlink.NewHandleAt(d.ns, unix.NETLINK_ROUTE, unix.NETLINK_GENERIC)
		if err != nil {
			return nil, fmt.Errorf("open netlink: %w", err)
		}
		d.h = h
	}
	return d.h, nil
}

// Close releases the netlink sockets. The driver reopens them if used again.
func (d *Driver) Close() error {
	if d.h != nil {
		d.h.Close()
		d.h = nil
	}
	return nil
}

// Overhead implements tunnel.Driver.
func (d *Driver) Overhead(outer tunnel.Family) int {
	n, err := tunnel.OverheadOf(d.name, outer)
	if err != nil {
		return 0
	}
	return n
}

// Ports implements tunnel.Driver. It is empty before SetupGateway or SetupClient.
func (d *Driver) Ports() []tunnel.Port {
	if !d.gateway && !d.client {
		return nil
	}
	return tunnel.PortsFor(d.name, d.cfg)
}

// ClientDevice implements tunnel.ClientDeviceNamer.
func (d *Driver) ClientDevice(f tunnel.Family) string { return d.clientDev[f] }

// badKernels are the kernel releases that oops in ipip_newlink (Proxmox bug 8264).
var badKernels = []string{"7.0.14-25-pve", "7.0.14-26-pve"}

// Check implements tunnel.Driver.
func (d *Driver) Check(cfg tunnel.Config) error {
	if err := tunnel.CheckFamilies(d.name, cfg.OuterFamily, cfg.Families); err != nil {
		return err
	}
	rel, err := d.host.release()
	if err != nil {
		return fmt.Errorf("read kernel release: %w", err)
	}
	for _, bad := range badKernels {
		if strings.HasPrefix(rel, bad) {
			return fmt.Errorf("kernel %s oops in ipip_newlink (Proxmox bug 8264, fixed in 7.0.14-28-pve), update the kernel", rel)
		}
	}
	if d.name == tunnel.IPIP {
		return nil
	}
	mods := []string{"fou"}
	if cfg.OuterFamily == tunnel.IPv6 {
		mods = append(mods, "fou6")
	}
	var missing []string
	for _, m := range mods {
		if !d.host.hasModule(m) {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("tunnel driver %s needs kernel module %s on the node, load it with modprobe or kernel_modules", d.name, strings.Join(missing, " and "))
	}
	return nil
}

// SetupGateway implements tunnel.Driver. It opens the receive ports and puts the
// tunnel addresses of the gateway on the loopback device, where they stay
// reachable through every peer device.
func (d *Driver) SetupGateway(cfg tunnel.GatewayConfig) error {
	h, err := d.handle()
	if err != nil {
		return err
	}
	if err := d.checkSelf(cfg.Self, cfg.OuterFamily); err != nil {
		return err
	}
	d.cfg, d.mtu, d.self = cfg.Config, cfg.MTU, cfg.Self
	v4, v6 := containsFamily(cfg.Families, tunnel.IPv4), containsFamily(cfg.Families, tunnel.IPv6)
	if err := d.checkMTU(cfg.MTU, v6); err != nil {
		return err
	}
	if err := d.ensureRx(h, cfg.OuterFamily, v4, v6); err != nil {
		return err
	}
	lo, err := h.LinkByName("lo")
	if err != nil {
		return fmt.Errorf("find lo: %w", err)
	}
	if err := h.LinkSetUp(lo); err != nil {
		return fmt.Errorf("set lo up: %w", err)
	}
	for _, a := range []netip.Addr{cfg.Self.IPv4, cfg.Self.IPv6} {
		if !a.IsValid() {
			continue
		}
		if err := h.AddrReplace(lo, nlutil.HostAddr(a)); err != nil {
			return fmt.Errorf("add gateway address %s to lo: %w", a, err)
		}
	}
	d.gateway = true
	return nil
}

// PeerDevices implements tunnel.PeerDeviceNamer.
func (d *Driver) PeerDevices(p tunnel.Peer) (dev4, dev6 string) {
	plans, err := d.plans(addr.FamilyOf(p.PodIP), p.IPv4.IsValid(), p.IPv6.IsValid())
	if err != nil {
		return "", ""
	}
	for _, pl := range plans {
		name := gatewayName(pl.tag, p.PodIP)
		if pl.tag == tagBoth || pl.tag == tagIPv4 {
			dev4 = name
		}
		if pl.tag == tagBoth || pl.tag == tagIPv6 {
			dev6 = name
		}
	}
	return dev4, dev6
}

// AddPeer implements tunnel.Driver.
func (d *Driver) AddPeer(p tunnel.Peer) error {
	if !d.gateway {
		return errors.New("AddPeer before SetupGateway")
	}
	h, err := d.handle()
	if err != nil {
		return err
	}
	outer := addr.FamilyOf(p.PodIP)
	if outer != d.cfg.OuterFamily {
		return fmt.Errorf("pod IP %s is not of the outer family %s", p.PodIP, d.cfg.OuterFamily)
	}
	plans, err := d.plans(outer, p.IPv4.IsValid(), p.IPv6.IsValid())
	if err != nil {
		return fmt.Errorf("peer %s: %w", p.PodIP, err)
	}
	if err := d.checkMTU(d.mtu, p.IPv6.IsValid()); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, pl := range plans {
		name := gatewayName(pl.tag, p.PodIP)
		want[name] = true
		link, err := d.ensureDevice(h, name, pl, d.self.PodIP, p.PodIP)
		if err != nil {
			return fmt.Errorf("peer %s: %w", p.PodIP, err)
		}
		var routes []netip.Addr
		for _, a := range []netip.Addr{p.IPv4, p.IPv6} {
			if a.IsValid() && (pl.tag == tagBoth || tagOf(a) == pl.tag) {
				routes = append(routes, a)
			}
		}
		if err := nlutil.SyncRoutes(h, link, routes); err != nil {
			return fmt.Errorf("peer %s: %w", p.PodIP, err)
		}
	}
	// A device of another layout, left by an earlier set of families, goes away.
	for _, tag := range []byte{tagIPv4, tagIPv6, tagBoth} {
		if name := gatewayName(tag, p.PodIP); !want[name] {
			if err := nlutil.DeleteLink(h, name); err != nil {
				return err
			}
		}
	}
	return nil
}

// RemovePeer implements tunnel.Driver.
func (d *Driver) RemovePeer(p tunnel.Peer) error {
	h, err := d.handle()
	if err != nil {
		return err
	}
	for _, tag := range []byte{tagIPv4, tagIPv6, tagBoth} {
		if err := nlutil.DeleteLink(h, gatewayName(tag, p.PodIP)); err != nil {
			return err
		}
	}
	return nil
}

// Peers implements tunnel.Driver. A peer is found by its devices and its tunnel
// addresses by the host routes into them, sorted by pod IP.
func (d *Driver) Peers() ([]tunnel.Peer, error) {
	h, err := d.handle()
	if err != nil {
		return nil, err
	}
	links, err := h.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	byPod := map[netip.Addr]*tunnel.Peer{}
	for _, l := range links {
		if !gatewayNameRE.MatchString(l.Attrs().Name) {
			continue
		}
		remote := remoteOf(l)
		if !remote.IsValid() {
			continue
		}
		p := byPod[remote]
		if p == nil {
			p = &tunnel.Peer{PodIP: remote}
			byPod[remote] = p
		}
		addrs, err := nlutil.HostRoutes(h, l)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if a.Is4() {
				p.IPv4 = a
			} else {
				p.IPv6 = a
			}
		}
	}
	out := make([]tunnel.Peer, 0, len(byPod))
	for _, p := range byPod {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PodIP.Less(out[j].PodIP) })
	return out, nil
}

// SetupClient implements tunnel.Driver.
func (d *Driver) SetupClient(cfg tunnel.ClientConfig, gw tunnel.Peer) error {
	h, err := d.handle()
	if err != nil {
		return err
	}
	if err := d.checkSelf(cfg.Self, cfg.OuterFamily); err != nil {
		return err
	}
	if addr.FamilyOf(gw.PodIP) != cfg.OuterFamily {
		return fmt.Errorf("gateway pod IP %s is not of the outer family %s", gw.PodIP, cfg.OuterFamily)
	}
	v4, v6 := cfg.Self.IPv4.IsValid(), cfg.Self.IPv6.IsValid()
	d.cfg, d.mtu, d.self = cfg.Config, cfg.MTU, cfg.Self
	if err := d.checkMTU(cfg.MTU, v6); err != nil {
		return err
	}
	plans, err := d.plans(cfg.OuterFamily, v4, v6)
	if err != nil {
		return err
	}
	if err := d.ensureRx(h, cfg.OuterFamily, v4, v6); err != nil {
		return err
	}
	want := map[string]bool{}
	clientDev := map[tunnel.Family]string{}
	for _, pl := range plans {
		name := clientName(pl.tag)
		want[name] = true
		link, err := d.ensureDevice(h, name, pl, cfg.Self.PodIP, gw.PodIP)
		if err != nil {
			return err
		}
		var addrs []netip.Addr
		for _, a := range []netip.Addr{cfg.Self.IPv4, cfg.Self.IPv6} {
			if a.IsValid() && (pl.tag == tagBoth || tagOf(a) == pl.tag) {
				addrs = append(addrs, a)
				clientDev[addr.FamilyOf(a)] = name
			}
		}
		if err := nlutil.SyncAddrs(h, link, addrs); err != nil {
			return err
		}
	}
	for _, tag := range []byte{tagIPv4, tagIPv6, tagBoth} {
		if name := clientName(tag); !want[name] {
			if err := nlutil.DeleteLink(h, name); err != nil {
				return err
			}
		}
	}
	d.clientDev = clientDev
	d.client = true
	return nil
}

func (d *Driver) checkSelf(self tunnel.Peer, outer tunnel.Family) error {
	if !self.PodIP.IsValid() || addr.FamilyOf(self.PodIP) != outer {
		return fmt.Errorf("pod IP %s is not of the outer family %s", self.PodIP, outer)
	}
	return nil
}

func (d *Driver) checkMTU(mtu int, v6 bool) error {
	if v6 && mtu != 0 && mtu < tunnel.MinIPv6MTU {
		return fmt.Errorf("tunnel MTU %d is below the IPv6 minimum %d", mtu, tunnel.MinIPv6MTU)
	}
	return nil
}

func containsFamily(fs []tunnel.Family, f tunnel.Family) bool {
	for _, x := range fs {
		if x == f {
			return true
		}
	}
	return false
}

func tagOf(a netip.Addr) byte {
	if a.Is4() {
		return tagIPv4
	}
	return tagIPv6
}
