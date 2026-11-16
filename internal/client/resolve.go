// SPDX-License-Identifier: GPL-3.0-only

package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/miekg/dns"
)

const (
	dnsPort    = "53"
	dnsTimeout = 2 * time.Second
)

// resolver asks the kube-dns servers directly. The pod resolv.conf points at the
// tunnel, which does not exist when the client resolves the gateway, so the
// system resolver is no option.
type resolver struct {
	port string
}

// lookup returns the A and AAAA addresses of name from the first server that
// answers with any. An absolute name is queried as given, no search path applies.
func (r resolver) lookup(ctx context.Context, name string, servers []netip.Addr) ([]netip.Addr, error) {
	port := r.port
	if port == "" {
		port = dnsPort
	}
	var errs []error
	for _, s := range servers {
		server := net.JoinHostPort(s.String(), port)
		var out []netip.Addr
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			got, err := query(ctx, server, dns.Fqdn(name), qtype)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s of %s at %s: %w", dns.TypeToString[qtype], name, s, err))
				continue
			}
			out = append(out, got...)
		}
		if len(out) > 0 {
			return dedup(out), nil
		}
	}
	if len(errs) == 0 {
		errs = append(errs, fmt.Errorf("no kube-dns server answered with an address for %s", name))
	}
	return nil, errors.Join(errs...)
}

func query(ctx context.Context, server, fqdn string, qtype uint16) ([]netip.Addr, error) {
	m := new(dns.Msg)
	m.SetQuestion(fqdn, qtype)
	m.RecursionDesired = true
	c := &dns.Client{Timeout: dnsTimeout}
	resp, _, err := c.ExchangeContext(ctx, m, server)
	if err == nil && resp.Truncated {
		c = &dns.Client{Net: "tcp", Timeout: dnsTimeout}
		resp, _, err = c.ExchangeContext(ctx, m, server)
	}
	if err != nil {
		return nil, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("answer %s", dns.RcodeToString[resp.Rcode])
	}
	var out []netip.Addr
	for _, rr := range resp.Answer {
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

// dedup sorts addresses IPv4 first and drops repeats.
func dedup(in []netip.Addr) []netip.Addr {
	sort.Slice(in, func(i, j int) bool { return in[i].Compare(in[j]) < 0 })
	out := in[:0]
	for i, a := range in {
		if i == 0 || a != in[i-1] {
			out = append(out, a)
		}
	}
	return out
}
