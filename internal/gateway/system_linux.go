// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/exit"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/iptun"
	"github.com/Ruakij/podexit/internal/tunnel/nlutil"
	"github.com/Ruakij/podexit/internal/tunnel/vxlan"
)

// systemDeps returns the kernel parts for the network namespace of the process.
// netns.None() stands for it: a handle to the own namespace would make every netlink
// socket call setns, which needs CAP_SYS_ADMIN, and the gateway holds only NET_ADMIN.
func systemDeps(cfg *config.ResolvedGateway) (Deps, error) {
	return SystemDepsAt(cfg, netns.None())
}

// SystemDepsAt returns the kernel parts of Deps for the network namespace ns: the
// tunnel driver, the firewall, the router, the exit watcher and the pod device.
// The caller keeps ns open until Close ran. netns.None() is the namespace of the process.
func SystemDepsAt(cfg *config.ResolvedGateway, ns netns.NsHandle) (Deps, error) {
	var d Deps
	var closers []func()
	fail := func(err error) (Deps, error) {
		for _, c := range closers {
			c()
		}
		return Deps{}, err
	}

	if cfg.Flags.TunnelDriver == tunnel.VXLAN {
		drv, err := vxlan.New(ns)
		if err != nil {
			return fail(err)
		}
		d.Tunnel = drv
		d.VXLANDevice = vxlan.GatewayDevice
		closers = append(closers, func() { _ = drv.Close() })
	} else {
		drv, err := iptun.New(cfg.Flags.TunnelDriver, ns)
		if err != nil {
			return fail(err)
		}
		d.Tunnel = drv
		closers = append(closers, func() { _ = drv.Close() })
	}

	r, err := route.NewAt(ns)
	if err != nil {
		return fail(fmt.Errorf("route: %w", err))
	}
	d.Router = r
	closers = append(closers, r.Close)

	iface := exit.DirectInterface
	if cfg.Exit == config.ExitVPN {
		iface = cfg.VPNInterface
	}
	w, err := exit.NewAt(ns, exit.Config{Interface: iface, Families: cfg.Addr.Active()})
	if err != nil {
		return fail(fmt.Errorf("exit watcher: %w", err))
	}
	d.Exit = w
	closers = append(closers, w.Close)

	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return fail(fmt.Errorf("netlink: %w", err))
	}
	d.Pod = &podLink{h: h, name: nft.DefaultPodInterface}
	closers = append(closers, h.Close)

	d.Firewall = firewall{fd: int(ns)}
	d.Close = func() {
		// Reverse order: the watcher before the handle it was built from.
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	return d, nil
}

type firewall struct{ fd int }

func (f firewall) Apply(spec nft.GatewaySpec) error { return nft.ApplyGateway(f.fd, spec) }

// podLink reads the pod network device by netlink.
type podLink struct {
	h    *netlink.Handle
	name string
}

func (l *podLink) Info() (LinkInfo, error) {
	link, err := l.h.LinkByName(l.name)
	if err != nil {
		return LinkInfo{}, err
	}
	as, err := nlutil.Dump(func() ([]netlink.Addr, error) { return l.h.AddrList(link, netlink.FAMILY_ALL) })
	if err != nil {
		return LinkInfo{}, err
	}
	info := LinkInfo{MTU: link.Attrs().MTU}
	for _, a := range as {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || a.Flags&unix.IFA_F_TENTATIVE != 0 {
			continue
		}
		info.Addrs = append(info.Addrs, ip)
	}
	return info, nil
}
