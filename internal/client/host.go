// SPDX-License-Identifier: GPL-3.0-only

package client

import (
	"errors"
	"net/netip"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// errLinkGone reports an interface that does not exist.
var errLinkGone = errors.New("no such interface")

// host is the kernel side of the client: the leak lock, the routes and the tunnel
// devices of one network namespace. The linux implementation talks netlink, the
// unit tests replace it with a recorder, so the start sequence is tested without
// a kernel.
type host interface {
	// ApplyLock installs or replaces the leak lock in one transaction.
	ApplyLock(spec nft.ClientSpec) error
	// Confine deletes every default route and routes cidrs via the pod network
	// gateway. The answers to connections that arrive on the pod interface keep
	// the routes of that interface.
	Confine(cidrs []netip.Prefix) error
	// PodLink reads the pod network interface.
	PodLink() (podLink, error)
	// SetupTunnel builds the tunnel of the named driver and returns the device
	// that carries each inner family of cfg. It is idempotent.
	SetupTunnel(driver string, cfg tunnel.ClientConfig, gw tunnel.Peer) (map[addr.Family]string, error)
	// LinkIndex returns the index of the interface dev, errLinkGone without one.
	LinkIndex(dev string) (int, error)
	// SetDefaults makes defs the only default routes.
	SetDefaults(defs []route.TunnelDefault) error
	// FlushConntrack deletes the conntrack entries towards and from a.
	FlushConntrack(a netip.Addr) error
	// Close releases the sockets.
	Close()
}

// podLink is what the client reads from the pod network interface.
type podLink struct {
	// MTU is the interface MTU.
	MTU int
	// IPs is the first global address of each family on the interface.
	IPs map[addr.Family]netip.Addr
}
