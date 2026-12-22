// SPDX-License-Identifier: GPL-3.0-only

//go:build linux

package client

import (
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
	// The drivers register themselves in tunnel.New.
	_ "github.com/Ruakij/podexit/internal/tunnel/iptun"
	"github.com/Ruakij/podexit/internal/tunnel/nlutil"
	_ "github.com/Ruakij/podexit/internal/tunnel/vxlan"
)

// linuxHost works in one network namespace through netlink.
type linuxHost struct {
	ns      netns.NsHandle
	h       *netlink.Handle
	router  *route.Router
	newDrv  func(name string) (tunnel.Driver, error)
	drvName string
	drv     tunnel.Driver
}

// newHost returns the host of the network namespace of the calling thread, which
// is the pod netns for the client process. netns.None() stands for it: a handle to
// the own namespace would make every netlink socket call setns, which needs
// CAP_SYS_ADMIN, and the sidecar holds only NET_ADMIN.
func newHost() (host, error) {
	return newHostAt(netns.None(), tunnel.New)
}

// newHostAt returns the host of the namespace ns. newDrv makes the tunnel
// drivers, so the netns tests can point them at a namespace.
func newHostAt(ns netns.NsHandle, newDrv func(string) (tunnel.Driver, error)) (*linuxHost, error) {
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	r, err := route.NewAt(ns)
	if err != nil {
		h.Close()
		return nil, fmt.Errorf("open netlink: %w", err)
	}
	return &linuxHost{ns: ns, h: h, router: r, newDrv: newDrv}, nil
}

func (l *linuxHost) ApplyLock(spec nft.ClientSpec) error { return nft.ApplyClient(int(l.ns), spec) }

func (l *linuxHost) Confine(cidrs []netip.Prefix) error {
	return l.router.ConfineClient(nft.DefaultPodInterface, cidrs, nft.ReplyMark)
}

func (l *linuxHost) LinkIndex(dev string) (int, error) {
	link, err := l.h.LinkByName(dev)
	var gone netlink.LinkNotFoundError
	if errors.As(err, &gone) {
		return 0, errLinkGone
	}
	if err != nil {
		return 0, err
	}
	return link.Attrs().Index, nil
}

func (l *linuxHost) SetDefaults(defs []route.TunnelDefault) error {
	return l.router.SetTunnelDefaults(defs)
}

func (l *linuxHost) FlushConntrack(a netip.Addr) error {
	n, err := l.router.FlushConntrack(a)
	if err == nil && n > 0 {
		klog.V(2).InfoS("conntrack entries of the old gateway flushed", "gatewayPod", a, "entries", n)
	}
	return err
}

func (l *linuxHost) PodLink() (podLink, error) {
	link, err := l.h.LinkByName(nft.DefaultPodInterface)
	if err != nil {
		return podLink{}, fmt.Errorf("find %s: %w", nft.DefaultPodInterface, err)
	}
	pl := podLink{MTU: link.Attrs().MTU, IPs: map[addr.Family]netip.Addr{}}
	addrs, err := nlutil.Dump(func() ([]netlink.Addr, error) { return l.h.AddrList(link, netlink.FAMILY_ALL) })
	if err != nil {
		return podLink{}, fmt.Errorf("list the addresses of %s: %w", nft.DefaultPodInterface, err)
	}
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || !ip.IsGlobalUnicast() || a.Flags&unix.IFA_F_TENTATIVE != 0 {
			continue
		}
		ip = ip.Unmap()
		if _, dup := pl.IPs[addr.FamilyOf(ip)]; !dup {
			pl.IPs[addr.FamilyOf(ip)] = ip
		}
	}
	return pl, nil
}

func (l *linuxHost) SetupTunnel(driver string, cfg tunnel.ClientConfig, gw tunnel.Peer) (map[addr.Family]string, error) {
	if l.drv == nil || l.drvName != driver {
		d, err := l.newDrv(driver)
		if err != nil {
			return nil, err
		}
		l.closeDriver()
		l.drv, l.drvName = d, driver
	}
	if err := l.drv.Check(cfg.Config); err != nil {
		return nil, err
	}
	if err := l.drv.SetupClient(cfg, gw); err != nil {
		return nil, err
	}
	namer, ok := l.drv.(tunnel.ClientDeviceNamer)
	if !ok {
		return nil, errors.New("the driver names no client device")
	}
	devs := map[addr.Family]string{}
	for _, f := range cfg.Families {
		if dev := namer.ClientDevice(f); dev != "" {
			devs[f] = dev
		}
	}
	return devs, nil
}

func (l *linuxHost) closeDriver() {
	if c, ok := l.drv.(io.Closer); ok {
		_ = c.Close()
	}
	l.drv = nil
}

func (l *linuxHost) Close() {
	l.closeDriver()
	l.router.Close()
	l.h.Close()
}
