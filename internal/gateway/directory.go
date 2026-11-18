// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"net/netip"
	"sync/atomic"

	"github.com/Ruakij/podexit/internal/dns"
)

// directory is the dns.Directory of the peer table. A reconcile swaps the whole
// index, so a query sees one consistent table.
type directory struct {
	idx atomic.Pointer[dirIndex]
}

type dirIndex struct {
	pods map[[2]string][2]netip.Addr
	rev  map[netip.Addr][2]string
}

var _ dns.Directory = (*directory)(nil)

// set replaces the index with the peers.
func (d *directory) set(peers []*Peer) {
	idx := &dirIndex{pods: make(map[[2]string][2]netip.Addr, len(peers)), rev: make(map[netip.Addr][2]string, 2*len(peers))}
	for _, p := range peers {
		k := [2]string{p.Pod.Namespace, p.Pod.Name}
		idx.pods[k] = [2]netip.Addr{p.IPv4, p.IPv6}
		for _, a := range []netip.Addr{p.IPv4, p.IPv6} {
			if a.IsValid() {
				idx.rev[a] = k
			}
		}
	}
	d.idx.Store(idx)
}

// Lookup implements dns.Directory.
func (d *directory) Lookup(namespace, pod string) (v4, v6 netip.Addr, ok bool) {
	idx := d.idx.Load()
	if idx == nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	a, ok := idx.pods[[2]string{namespace, pod}]
	return a[0], a[1], ok
}

// Reverse implements dns.Directory.
func (d *directory) Reverse(a netip.Addr) (namespace, pod string, ok bool) {
	idx := d.idx.Load()
	if idx == nil {
		return "", "", false
	}
	k, ok := idx.rev[a]
	return k[0], k[1], ok
}
