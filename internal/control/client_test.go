// SPDX-License-Identifier: GPL-3.0-only

package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Ruakij/podexit/internal/api"
)

// fakeGateway is a socket the test drives by hand.
type fakeGateway struct {
	conn *net.UDPConn
	ap   netip.AddrPort
}

func newFakeGateway(t *testing.T) *fakeGateway {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &fakeGateway{conn: c, ap: c.LocalAddr().(*net.UDPAddr).AddrPort()}
}

// read returns the next datagram and its sender.
func (g *fakeGateway) read(t *testing.T) ([]byte, netip.AddrPort) {
	t.Helper()
	_ = g.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2000)
	n, from, err := g.conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("fake gateway read: %v", err)
	}
	return buf[:n], from
}

func (g *fakeGateway) write(t *testing.T, to netip.AddrPort, data []byte) {
	t.Helper()
	if _, err := g.conn.WriteToUDPAddrPort(data, to); err != nil {
		t.Fatal(err)
	}
}

func mustMarshal(t *testing.T, m api.Message) []byte {
	t.Helper()
	b, err := api.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEchoIgnoresForgeries(t *testing.T) {
	g := newFakeGateway(t)
	other := newFakeGateway(t)
	done := make(chan error, 1)
	var reply *api.EchoReply
	go func() {
		var err error
		reply, err = Echo(context.Background(), g.ap, 7, WithTimeout(time.Second), WithRetries(0))
		done <- err
	}()
	_, from := g.read(t)

	good := &api.EchoReply{Seq: 7, InstanceID: "real", ParamsDigest: "d"}
	// A reply from another port of the same host, one with the wrong sequence
	// number, garbage and a reply of the wrong type come first and must be ignored.
	other.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 7, InstanceID: "forged", ParamsDigest: "d"}))
	g.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 6, InstanceID: "stale", ParamsDigest: "d"}))
	g.write(t, from, []byte("garbage"))
	g.write(t, from, mustMarshal(t, okReply()))
	g.write(t, from, mustMarshal(t, good))

	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if reply.InstanceID != "real" {
		t.Errorf("accepted %q", reply.InstanceID)
	}
}

func TestOnlyForgeriesTimeOut(t *testing.T) {
	g := newFakeGateway(t)
	other := newFakeGateway(t)
	go func() {
		_, from := g.read(t)
		other.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 1, InstanceID: "forged", ParamsDigest: "d"}))
	}()
	_, err := Echo(context.Background(), g.ap, 1, WithTimeout(300*time.Millisecond), WithRetries(0))
	if !errors.Is(err, ErrNoReply) {
		t.Errorf("err = %v, want ErrNoReply", err)
	}
}

func TestHelloRetriesUntilReply(t *testing.T) {
	g := newFakeGateway(t)
	go func() {
		g.read(t) // first send ignored
		_, from := g.read(t)
		g.write(t, from, mustMarshal(t, okReply()))
	}()
	r, err := Hello(context.Background(), g.ap, "v", WithTimeout(100*time.Millisecond), WithRetries(2))
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != api.StatusOK {
		t.Errorf("status %s", r.Status)
	}
}

func TestHelloReturnsNonOKStatus(t *testing.T) {
	g := newFakeGateway(t)
	go func() {
		_, from := g.read(t)
		g.write(t, from, mustMarshal(t, &api.HelloReply{Status: api.StatusUnknown, InstanceID: "i", Message: "not yet"}))
	}()
	r, err := Hello(context.Background(), g.ap, "v", fast()...)
	if err != nil || r.Status != api.StatusUnknown {
		t.Errorf("reply %+v err %v", r, err)
	}
}

func TestHelloCountsAttempts(t *testing.T) {
	g := newFakeGateway(t)
	sent := make(chan int, 1)
	go func() {
		n := 0
		_ = g.conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 2000)
		for {
			if _, _, err := g.conn.ReadFromUDPAddrPort(buf); err != nil {
				sent <- n
				return
			}
			n++
		}
	}()
	_, err := Hello(context.Background(), g.ap, "v", WithTimeout(50*time.Millisecond), WithRetries(2))
	if !errors.Is(err, ErrNoReply) {
		t.Fatalf("err = %v", err)
	}
	if n := <-sent; n != 3 {
		t.Errorf("gateway saw %d sends, want 3", n)
	}
}

func TestContextCancelEndsCall(t *testing.T) {
	g := newFakeGateway(t)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	_, err := Hello(ctx, g.ap, "v", WithTimeout(5*time.Second))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("returned after %v", d)
	}
}

func TestInvalidInputs(t *testing.T) {
	g := newFakeGateway(t)
	if _, err := Hello(context.Background(), g.ap, "", fast()...); err == nil {
		t.Error("empty client version accepted")
	}
	if _, err := Hello(context.Background(), netip.AddrPort{}, "v", fast()...); err == nil {
		t.Error("zero gateway accepted")
	}
	if _, err := Hello(context.Background(), g.ap, "v", WithTimeout(0)); err == nil {
		t.Error("zero timeout accepted")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := newLimiter(2, 4, 2, func() time.Time { return now })
	a, b, c := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	for i := range 4 {
		if !l.allow(a) {
			t.Fatalf("burst request %d refused", i)
		}
	}
	if l.allow(a) {
		t.Error("request over the burst allowed")
	}
	now = now.Add(500 * time.Millisecond)
	if !l.allow(a) || l.allow(a) {
		t.Error("refill of one token not honoured")
	}
	if !l.allow(b) {
		t.Fatal("second source refused")
	}
	// The map is full of busy sources: a third is refused until one refills.
	if l.allow(c) {
		t.Error("new source allowed with a full map")
	}
	now = now.Add(10 * time.Second)
	if !l.allow(c) {
		t.Error("new source refused although idle buckets can be purged")
	}
	if len(l.buckets) != 1 {
		t.Errorf("%d buckets after purge", len(l.buckets))
	}
}
