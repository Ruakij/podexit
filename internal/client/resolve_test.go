// SPDX-License-Identifier: GPL-3.0-only

package client

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"testing"

	"github.com/miekg/dns"
)

// dnsServer answers the zone from a map and NXDOMAIN for the rest.
func dnsServer(t *testing.T, a map[string][]string) (netip.Addr, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		ips, ok := a[q.Name]
		if !ok {
			m.Rcode = dns.RcodeNameError
		}
		for _, s := range ips {
			ip := net.ParseIP(s)
			switch {
			case q.Qtype == dns.TypeA && ip.To4() != nil:
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: ip})
			case q.Qtype == dns.TypeAAAA && ip.To4() == nil:
				m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: ip})
			}
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	if _, err := strconv.Atoi(port); err != nil {
		t.Fatal(err)
	}
	return netip.MustParseAddr("127.0.0.1"), port
}

func TestResolveBothFamilies(t *testing.T) {
	srv, port := dnsServer(t, map[string][]string{"gw.vpn.svc.cluster.local.": {"10.42.0.7", "fd42::7"}})
	got, err := resolver{port: port}.lookup(context.Background(), "gw.vpn.svc.cluster.local", []netip.Addr{srv})
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("10.42.0.7"), netip.MustParseAddr("fd42::7")}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestResolveNXDOMAINIsAnError(t *testing.T) {
	srv, port := dnsServer(t, nil)
	if _, err := (resolver{port: port}).lookup(context.Background(), "gw.example", []netip.Addr{srv}); err == nil {
		t.Fatal("no error for NXDOMAIN")
	}
}
