// SPDX-License-Identifier: GPL-3.0-only

package controller

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeDNS answers every A query with a and every AAAA query as the table says.
type fakeDNS struct {
	a    []string
	aaaa []string
	// rcodeA and rcodeAAAA are the response codes, NOERROR with no answer is NODATA.
	rcodeA, rcodeAAAA int
}

func (f fakeDNS) serve(t *testing.T) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative, m.RecursionAvailable = true, true
		q := r.Question[0]
		var ips []string
		switch q.Qtype {
		case dns.TypeA:
			ips, m.Rcode = f.a, f.rcodeA
		case dns.TypeAAAA:
			ips, m.Rcode = f.aaaa, f.rcodeAAAA
		}
		for _, ip := range ips {
			rr, err := dns.NewRR(q.Name + " 30 IN " + dns.TypeToString[q.Qtype] + " " + ip)
			if err != nil {
				t.Error(err)
				continue
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
}

func lookupOf(t *testing.T, f fakeDNS) ([]netip.Addr, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return familyLookup(f.serve(t))(ctx, "gw.vpn.svc.cluster.local.")
}

func TestFamilyLookupDualStack(t *testing.T) {
	got, err := lookupOf(t, fakeDNS{a: []string{"10.43.0.5"}, aaaa: []string{"fd43::5"}})
	want := []netip.Addr{netip.MustParseAddr("10.43.0.5"), netip.MustParseAddr("fd43::5")}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v, want %v", got, err, want)
	}
}

// A Service of one family has no record of the other, which is no error.
func TestFamilyLookupNoDataIsAnEmptyFamily(t *testing.T) {
	got, err := lookupOf(t, fakeDNS{a: []string{"10.43.0.5"}})
	if err != nil || !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("10.43.0.5")}) {
		t.Errorf("IPv4 only: %v, %v", got, err)
	}
	got, err = lookupOf(t, fakeDNS{aaaa: []string{"fd43::5"}})
	if err != nil || !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("fd43::5")}) {
		t.Errorf("IPv6 only: %v, %v", got, err)
	}
}

// An AAAA query that fails with SERVFAIL must not pass as an IPv4 only Service: the
// digest of the pods would lose the IPv6 cluster IP.
func TestFamilyLookupServfailFailsTheLookup(t *testing.T) {
	for name, f := range map[string]fakeDNS{
		"AAAA servfail": {a: []string{"10.43.0.5"}, rcodeAAAA: dns.RcodeServerFailure},
		"A servfail":    {aaaa: []string{"fd43::5"}, rcodeA: dns.RcodeServerFailure},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := lookupOf(t, f); err == nil {
				t.Errorf("got %v with no error", got)
			}
		})
	}
	// The default resolver shows what the lookup guards against.
	f := fakeDNS{a: []string{"10.43.0.5"}, rcodeAAAA: dns.RcodeServerFailure}
	r := f.serve(t)
	r.StrictErrors = false
	if got, err := r.LookupNetIP(context.Background(), "ip", "gw.vpn.svc.cluster.local."); err != nil || len(got) != 1 {
		t.Skipf("the resolver does not return a partial answer here: %v, %v", got, err)
	}
}

func TestFamilyLookupNothingIsAnEmptyResult(t *testing.T) {
	got, err := lookupOf(t, fakeDNS{rcodeA: dns.RcodeNameError, rcodeAAAA: dns.RcodeNameError})
	if err != nil || len(got) != 0 {
		t.Errorf("got %v, %v", got, err)
	}
}
