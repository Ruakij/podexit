// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"net"
	"net/netip"
	"sync"
)

// The number of queries that may wait for the servers of one pool at the same
// time.
const (
	maxInFlight          = 512
	maxInFlightPerClient = 64
)

// limiter bounds the forwarded queries in flight to a pool. Each holds a
// goroutine, a socket and a receive buffer of the size the client announces, so
// without it one client could exhaust the memory of the gateway. Every pool has
// its own, so that a silent VPN upstream leaves the cluster DNS usable. With the
// two pools at most 1024 queries are in flight, 128 of one client, and their
// receive buffers take at most 64 MiB.
type limiter struct {
	mu    sync.Mutex
	total int
	per   map[netip.Addr]int
}

func newLimiter() *limiter { return &limiter{per: map[netip.Addr]int{}} }

// take reserves a slot for a query from client. If ok, release frees it.
func (l *limiter) take(client net.Addr) (release func(), ok bool) {
	ap, _ := netip.ParseAddrPort(client.String())
	ip := ap.Addr().Unmap()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxInFlight || l.per[ip] >= maxInFlightPerClient {
		return nil, false
	}
	l.total++
	l.per[ip]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.total--
		if l.per[ip]--; l.per[ip] == 0 {
			delete(l.per, ip)
		}
	}, true
}
