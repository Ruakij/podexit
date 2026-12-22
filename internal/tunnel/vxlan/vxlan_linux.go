// SPDX-License-Identifier: GPL-3.0-only

package vxlan

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/nlutil"
)

func init() {
	tunnel.Register(tunnel.VXLAN, func() tunnel.Driver {
		d, err := New(netns.None())
		if err != nil {
			panic(err)
		}
		return d
	})
}

// Device names. The client device is the one the route package points its routes
// into, for both inner families.
const (
	GatewayDevice = "pevxlan"
	ClientDevice  = "podexit"
)

// MAC returns the MAC address of the peer. It is locally administered and unicast,
// derived from the IPv4 tunnel address if the peer has one (injective), else from a
// hash of the IPv6 tunnel address.
func MAC(p tunnel.Peer) net.HardwareAddr {
	if p.IPv4.IsValid() {
		a := p.IPv4.As4()
		return net.HardwareAddr{0x02, 0x00, a[0], a[1], a[2], a[3]}
	}
	a := p.IPv6.As16()
	sum := sha256.Sum256(a[:])
	return net.HardwareAddr{0x06, sum[0], sum[1], sum[2], sum[3], sum[4]}
}

// Driver is the vxlan driver for one side of one network namespace.
type Driver struct {
	ns netns.NsHandle
	h  *netlink.Handle

	cfg  tunnel.Config
	mtu  int
	self tunnel.Peer
	// dev is the device name of the side set up, empty before setup.
	dev string
}

var (
	_ tunnel.Driver            = (*Driver)(nil)
	_ tunnel.ClientDeviceNamer = (*Driver)(nil)
)

// New returns the vxlan driver working in the network namespace ns. netns.None()
// means the namespace of the process. The netlink socket opens on first use, Close
// releases it.
func New(ns netns.NsHandle) (*Driver, error) {
	return &Driver{ns: ns}, nil
}

func (d *Driver) handle() (*netlink.Handle, error) {
	if d.h == nil {
		h, err := netlink.NewHandleAt(d.ns, unix.NETLINK_ROUTE)
		if err != nil {
			return nil, fmt.Errorf("open netlink: %w", err)
		}
		d.h = h
	}
	return d.h, nil
}

// Close releases the netlink socket. The driver reopens it if used again.
func (d *Driver) Close() error {
	if d.h != nil {
		d.h.Close()
		d.h = nil
	}
	return nil
}

// Overhead implements tunnel.Driver.
func (d *Driver) Overhead(outer tunnel.Family) int {
	n, err := tunnel.OverheadOf(tunnel.VXLAN, outer)
	if err != nil {
		return 0
	}
	return n
}

// Ports implements tunnel.Driver. It is empty before SetupGateway or SetupClient.
func (d *Driver) Ports() []tunnel.Port {
	if d.dev == "" {
		return nil
	}
	return tunnel.PortsFor(tunnel.VXLAN, d.cfg)
}

// ClientDevice implements tunnel.ClientDeviceNamer. One device carries both
// families.
func (d *Driver) ClientDevice(f tunnel.Family) string {
	if d.dev != ClientDevice {
		return ""
	}
	switch f {
	case tunnel.IPv4:
		if d.self.IPv4.IsValid() {
			return ClientDevice
		}
	case tunnel.IPv6:
		if d.self.IPv6.IsValid() {
			return ClientDevice
		}
	}
	return ""
}

// Check implements tunnel.Driver. The vxlan module loads on demand, so only the
// structural limits are checked.
func (d *Driver) Check(cfg tunnel.Config) error {
	if err := tunnel.CheckFamilies(tunnel.VXLAN, cfg.OuterFamily, cfg.Families); err != nil {
		return err
	}
	if cfg.VXLANPort == 0 {
		return errors.New("tunnel driver vxlan has no UDP port")
	}
	return nil
}

// SetupGateway implements tunnel.Driver. It creates the device with the tunnel
// addresses of the gateway.
func (d *Driver) SetupGateway(cfg tunnel.GatewayConfig) error {
	return d.setup(GatewayDevice, cfg.Config, cfg.Self, cfg.MTU)
}

// SetupClient implements tunnel.Driver. The device has the client addresses, the
// gateway is its only peer.
func (d *Driver) SetupClient(cfg tunnel.ClientConfig, gw tunnel.Peer) error {
	if addr.FamilyOf(gw.PodIP) != cfg.OuterFamily {
		return fmt.Errorf("gateway pod IP %s is not of the outer family %s", gw.PodIP, cfg.OuterFamily)
	}
	if err := d.setup(ClientDevice, cfg.Config, cfg.Self, cfg.MTU); err != nil {
		return err
	}
	h, err := d.handle()
	if err != nil {
		return err
	}
	l, err := h.LinkByName(ClientDevice)
	if err != nil {
		return fmt.Errorf("find device %s: %w", ClientDevice, err)
	}
	have, err := entries(h, l)
	if err != nil {
		return err
	}
	for _, e := range have {
		if e.peer.PodIP != gw.PodIP {
			if err := removeEntry(h, l, e); err != nil {
				return err
			}
		}
	}
	return d.addPeer(h, l, gw)
}

// setup creates or adopts the device and puts the addresses of self on it.
func (d *Driver) setup(name string, cfg tunnel.Config, self tunnel.Peer, mtu int) error {
	h, err := d.handle()
	if err != nil {
		return err
	}
	if !self.PodIP.IsValid() || addr.FamilyOf(self.PodIP) != cfg.OuterFamily {
		return fmt.Errorf("pod IP %s is not of the outer family %s", self.PodIP, cfg.OuterFamily)
	}
	if !self.IPv4.IsValid() && !self.IPv6.IsValid() {
		return errors.New("no tunnel address")
	}
	if self.IPv6.IsValid() && mtu != 0 && mtu < tunnel.MinIPv6MTU {
		return fmt.Errorf("tunnel MTU %d is below the IPv6 minimum %d", mtu, tunnel.MinIPv6MTU)
	}
	if cfg.VXLANPort == 0 || cfg.VXLANID == 0 {
		return errors.New("tunnel driver vxlan needs a UDP port and a VNI")
	}
	want := &netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: name, MTU: mtu, HardwareAddr: MAC(self)},
		VxlanId:   int(cfg.VXLANID),
		SrcAddr:   self.PodIP.AsSlice(),
		Port:      int(cfg.VXLANPort),
		// No learning and no all-zero forwarding entry: nothing floods and a frame to
		// an unknown MAC is dropped.
		Learning: false,
	}
	existing, err := h.LinkByName(name)
	switch {
	case err == nil:
		if !sameDevice(existing, want) {
			if err := h.LinkDel(existing); err != nil {
				return fmt.Errorf("replace device %s: %w", name, err)
			}
			existing = nil
		}
	case errors.As(err, &netlink.LinkNotFoundError{}):
		existing = nil
	default:
		return fmt.Errorf("find device %s: %w", name, err)
	}
	if existing == nil {
		if err := h.LinkAdd(want); err != nil {
			return fmt.Errorf("create device %s: %w", name, err)
		}
	}
	l, err := h.LinkByName(name)
	if err != nil {
		return fmt.Errorf("find device %s: %w", name, err)
	}
	if mtu > 0 && l.Attrs().MTU != mtu {
		if err := h.LinkSetMTU(l, mtu); err != nil {
			return fmt.Errorf("set MTU %d on %s: %w", mtu, name, err)
		}
	}
	if err := h.LinkSetUp(l); err != nil {
		return fmt.Errorf("set %s up: %w", name, err)
	}
	var addrs []netip.Addr
	for _, a := range []netip.Addr{self.IPv4, self.IPv6} {
		if a.IsValid() {
			addrs = append(addrs, a)
		}
	}
	if err := nlutil.SyncAddrs(h, l, addrs); err != nil {
		return err
	}
	d.cfg, d.mtu, d.self, d.dev = cfg, mtu, self, name
	return nil
}

func sameDevice(l netlink.Link, want *netlink.Vxlan) bool {
	v, ok := l.(*netlink.Vxlan)
	if !ok {
		return false
	}
	return v.VxlanId == want.VxlanId && v.Port == want.Port && v.SrcAddr.Equal(want.SrcAddr) &&
		!v.Learning && v.HardwareAddr.String() == want.HardwareAddr.String()
}

// device returns the device of the side set up.
func (d *Driver) device() (*netlink.Handle, netlink.Link, error) {
	h, err := d.handle()
	if err != nil {
		return nil, nil, err
	}
	l, err := h.LinkByName(GatewayDevice)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return nil, nil, fmt.Errorf("find device %s: %w: %w", GatewayDevice, tunnel.ErrNoDevice, err)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("find device %s: %w", GatewayDevice, err)
	}
	return h, l, nil
}

// AddPeer implements tunnel.Driver.
func (d *Driver) AddPeer(p tunnel.Peer) error {
	if d.dev != GatewayDevice {
		return errors.New("AddPeer before SetupGateway")
	}
	if addr.FamilyOf(p.PodIP) != d.cfg.OuterFamily {
		return fmt.Errorf("pod IP %s is not of the outer family %s", p.PodIP, d.cfg.OuterFamily)
	}
	h, l, err := d.device()
	if err != nil {
		return err
	}
	// Another MAC for the same pod IP is a peer whose addresses changed.
	have, err := entries(h, l)
	if err != nil {
		return err
	}
	for _, e := range have {
		if e.peer.PodIP == p.PodIP && !macEqual(e.mac, MAC(p)) {
			if err := removeEntry(h, l, e); err != nil {
				return err
			}
		}
	}
	return d.addPeer(h, l, p)
}

// RemovePeer implements tunnel.Driver.
func (d *Driver) RemovePeer(p tunnel.Peer) error {
	h, err := d.handle()
	if err != nil {
		return err
	}
	l, err := h.LinkByName(GatewayDevice)
	if err != nil {
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			return nil
		}
		return fmt.Errorf("find device %s: %w", GatewayDevice, err)
	}
	have, err := entries(h, l)
	if err != nil {
		return err
	}
	for _, e := range have {
		if e.peer.PodIP == p.PodIP {
			if err := removeEntry(h, l, e); err != nil {
				return err
			}
		}
	}
	return nil
}

// Peers implements tunnel.Driver, sorted by pod IP.
func (d *Driver) Peers() ([]tunnel.Peer, error) {
	h, err := d.handle()
	if err != nil {
		return nil, err
	}
	l, err := h.LinkByName(GatewayDevice)
	if err != nil {
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			return nil, nil
		}
		return nil, fmt.Errorf("find device %s: %w", GatewayDevice, err)
	}
	have, err := entries(h, l)
	if err != nil {
		return nil, err
	}
	out := make([]tunnel.Peer, len(have))
	for i, e := range have {
		out[i] = e.peer
	}
	return out, nil
}

func macEqual(a, b net.HardwareAddr) bool { return a.String() == b.String() }

// fdb is a forwarding entry: the MAC and the pod IP behind it.
func fdb(l netlink.Link, mac net.HardwareAddr, pod netip.Addr) *netlink.Neigh {
	return &netlink.Neigh{
		LinkIndex: l.Attrs().Index, Family: unix.AF_BRIDGE, State: netlink.NUD_PERMANENT,
		Flags: netlink.NTF_SELF, IP: pod.AsSlice(), HardwareAddr: mac,
	}
}

// neigh is a permanent neighbour entry of a tunnel address.
func neigh(l netlink.Link, mac net.HardwareAddr, a netip.Addr) *netlink.Neigh {
	fam := unix.AF_INET
	if a.Is6() {
		fam = unix.AF_INET6
	}
	return &netlink.Neigh{
		LinkIndex: l.Attrs().Index, Family: fam, State: netlink.NUD_PERMANENT,
		IP: a.AsSlice(), HardwareAddr: mac,
	}
}

// addPeer makes the entries of p exist and removes the neighbour entries of
// addresses the peer no longer has.
func (d *Driver) addPeer(h *netlink.Handle, l netlink.Link, p tunnel.Peer) error {
	mac := MAC(p)
	if err := h.NeighSet(fdb(l, mac, p.PodIP)); err != nil {
		return fmt.Errorf("forwarding entry %s to %s: %w", mac, p.PodIP, err)
	}
	for _, a := range []netip.Addr{p.IPv4, p.IPv6} {
		if !a.IsValid() {
			continue
		}
		if err := h.NeighSet(neigh(l, mac, a)); err != nil {
			return fmt.Errorf("neighbour entry %s for %s: %w", mac, a, err)
		}
		if err := nlutil.AddRoute(h, l, a); err != nil {
			return err
		}
	}
	cur, err := entries(h, l)
	if err != nil {
		return err
	}
	for _, e := range cur {
		if !macEqual(e.mac, mac) {
			continue
		}
		for _, a := range []netip.Addr{e.peer.IPv4, e.peer.IPv6} {
			if a.IsValid() && a != p.IPv4 && a != p.IPv6 {
				if err := delAddr(h, l, mac, a); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func delAddr(h *netlink.Handle, l netlink.Link, mac net.HardwareAddr, a netip.Addr) error {
	if err := h.NeighDel(neigh(l, mac, a)); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove neighbour entry for %s: %w", a, err)
	}
	return nlutil.DelRoute(h, l, a)
}

// entry is a peer as read from the kernel, with the MAC that keys it.
type entry struct {
	peer tunnel.Peer
	mac  net.HardwareAddr
}

// removeEntry deletes the forwarding and neighbour entries of e and the routes.
func removeEntry(h *netlink.Handle, l netlink.Link, e entry) error {
	for _, a := range []netip.Addr{e.peer.IPv4, e.peer.IPv6} {
		if a.IsValid() {
			if err := delAddr(h, l, e.mac, a); err != nil {
				return err
			}
		}
	}
	if err := h.NeighDel(fdb(l, e.mac, e.peer.PodIP)); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove forwarding entry %s: %w", e.mac, err)
	}
	return nil
}

// entries reads the peers of the device, sorted by pod IP. A forwarding entry
// gives the pod IP, the neighbour entries with the same MAC give the tunnel
// addresses.
func entries(h *netlink.Handle, l netlink.Link) ([]entry, error) {
	idx := l.Attrs().Index
	fdbs, err := nlutil.Dump(func() ([]netlink.Neigh, error) { return h.NeighList(idx, unix.AF_BRIDGE) })
	if err != nil {
		return nil, fmt.Errorf("list forwarding entries: %w", err)
	}
	byMAC := map[string]*entry{}
	for _, n := range fdbs {
		pod, ok := netip.AddrFromSlice(n.IP)
		if !ok || n.State&netlink.NUD_PERMANENT == 0 || len(n.HardwareAddr) != 6 {
			continue
		}
		byMAC[n.HardwareAddr.String()] = &entry{peer: tunnel.Peer{PodIP: pod.Unmap()}, mac: n.HardwareAddr}
	}
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		ns, err := nlutil.Dump(func() ([]netlink.Neigh, error) { return h.NeighList(idx, fam) })
		if err != nil {
			return nil, fmt.Errorf("list neighbour entries: %w", err)
		}
		for _, n := range ns {
			e := byMAC[n.HardwareAddr.String()]
			a, ok := netip.AddrFromSlice(n.IP)
			if e == nil || !ok || n.State&netlink.NUD_PERMANENT == 0 {
				continue
			}
			if a = a.Unmap(); a.Is4() {
				e.peer.IPv4 = a
			} else {
				e.peer.IPv6 = a
			}
		}
	}
	out := make([]entry, 0, len(byMAC))
	for _, e := range byMAC {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].peer.PodIP.Less(out[j].peer.PodIP) })
	return out, nil
}
