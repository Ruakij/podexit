// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A client with too many queries waiting for a silent upstream is refused, while
// cluster names and the names of the gateway itself are still answered.
func TestQueriesInFlightAreBounded(t *testing.T) {
	release := make(chan struct{})
	silent := startFake(t, func(_ string, r *dns.Msg) *dns.Msg { <-release; return answerA(r, "10.0.0.1") })
	kube := startFake(t, answerWith("10.0.0.2"))
	srv := start(t, Config{Kubernetes: []netip.AddrPort{kube.addr}, Upstream: silent.addr, Timeout: 10 * time.Second})
	t.Cleanup(func() { close(release) })

	c, err := net.Dial("udp", srv.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	for i := range maxInFlightPerClient {
		b, err := newQuery("slow.example.", dns.TypeA).Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		// One at a time, so no socket buffer overflows.
		for deadline := time.Now().Add(5 * time.Second); silent.count() <= i; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("query %d did not reach the upstream", i)
			}
		}
	}

	if m := ask(t, srv, "one.more.example.", dns.TypeA); m.Rcode != dns.RcodeRefused {
		t.Errorf("rcode %s over the limit, want REFUSED", dns.RcodeToString[m.Rcode])
	}
	if m := ask(t, srv, "web.default.svc.cluster.local.", dns.TypeA); m.Rcode != dns.RcodeSuccess {
		t.Errorf("rcode %s for a cluster name while the upstream is silent", dns.RcodeToString[m.Rcode])
	}
	if m := ask(t, srv, "gateway.podexit.internal.", dns.TypeA); m.Rcode != dns.RcodeSuccess {
		t.Errorf("rcode %s for a zone name over the limit", dns.RcodeToString[m.Rcode])
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter()
	client := func(i int) net.Addr {
		return &net.UDPAddr{IP: net.IPv4(198, 18, byte(i>>8), byte(i)), Port: 1000}
	}
	var releases []func()
	for i := range maxInFlight {
		release, ok := l.take(client(i / maxInFlightPerClient))
		if !ok {
			t.Fatalf("query %d refused", i)
		}
		releases = append(releases, release)
	}
	if _, ok := l.take(client(maxInFlight)); ok {
		t.Error("another client passed the global limit")
	}
	releases[0]()
	if _, ok := l.take(client(1)); ok {
		t.Error("a client at its limit passed")
	}
	if _, ok := l.take(client(0)); !ok {
		t.Error("a released slot is not free")
	}
	for _, release := range releases[1:] {
		release()
	}
	if l.total != 1 || len(l.per) != 1 {
		t.Errorf("total %d, clients %d after the releases", l.total, len(l.per))
	}
}
