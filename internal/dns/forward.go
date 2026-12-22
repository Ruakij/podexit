// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"k8s.io/klog/v2"
)

// pool is an ordered set of servers that answer the same names. A query goes to
// the server that answered last and fails over to the others in order.
type pool struct {
	servers []string
	timeout time.Duration
	// dialer binds the sockets to an interface, nil leaves them unbound. A loopback
	// server is always queried unbound: it runs in the pod itself (the resolver of the
	// VPN client), and a route lookup bound to the exit interface would send the query
	// into the VPN instead of to lo.
	dialer *net.Dialer
	// start is the index of the server tried first. Moving it to the last good
	// server spares later queries the timeout of a dead one.
	start atomic.Uint32
	limit *limiter
}

// newPool returns a pool of servers. A non-empty device binds its sockets to that interface.
func newPool(servers []netip.AddrPort, timeout time.Duration, device string) *pool {
	p := &pool{timeout: timeout, limit: newLimiter()}
	if device != "" {
		p.dialer = &net.Dialer{Timeout: timeout, Control: bindToDevice(device)}
	}
	for _, s := range servers {
		if s.Port() == 0 {
			s = netip.AddrPortFrom(s.Addr(), 53)
		}
		p.servers = append(p.servers, s.String())
	}
	return p
}

// exchange sends req to the pool and returns the response and the server that
// sent it. tcp selects the transport of the client query: a UDP query is retried
// over TCP when the server truncates. A SERVFAIL or REFUSED answer counts as a
// failure unless every server gives one, then the last of them is returned.
func (p *pool) exchange(ctx context.Context, req *dns.Msg, tcp bool) (*dns.Msg, string, error) {
	n := len(p.servers)
	first := int(p.start.Load()) % n
	var failed *dns.Msg
	var failedBy string
	var lastErr error
	for i := range n {
		idx := (first + i) % n
		srv := p.servers[idx]
		resp, err := p.try(ctx, req, srv, tcp)
		if err != nil {
			klog.V(2).InfoS("upstream failed", "upstream", srv, "err", err)
			lastErr = err
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
			failed, failedBy = resp, srv
			continue
		}
		p.start.Store(uint32(idx))
		return resp, srv, nil
	}
	if failed != nil {
		return failed, failedBy, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no server")
	}
	return nil, "", lastErr
}

func (p *pool) try(ctx context.Context, req *dns.Msg, srv string, tcp bool) (*dns.Msg, error) {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	resp, err := p.once(ctx, req, srv, network)
	if err != nil || !resp.Truncated || tcp {
		return resp, err
	}
	full, err := p.once(ctx, req, srv, "tcp")
	if err != nil {
		// The client sees the truncated answer and retries over TCP itself.
		klog.V(2).InfoS("tcp retry of a truncated answer failed", "upstream", srv, "err", err)
		return resp, nil
	}
	return full, nil
}

func (p *pool) once(ctx context.Context, req *dns.Msg, srv, network string) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	dialer := p.dialer
	if ap, err := netip.ParseAddrPort(srv); err == nil && ap.Addr().IsLoopback() {
		dialer = nil
	}
	c := dns.Client{Net: network, Timeout: p.timeout, Dialer: dialer}
	resp, _, err := c.ExchangeContext(ctx, req, srv)
	return resp, err
}
