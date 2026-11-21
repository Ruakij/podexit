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

	good := &api.EchoReply{Seq: 7, InstanceID: "real", ParamsDigest: "d", Nonce: testNonce}
	// A reply from another port of the same host, one with the wrong sequence
	// number, garbage and a reply of the wrong type come first and must be ignored.
	other.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 7, InstanceID: "forged", ParamsDigest: "d", Nonce: testNonce}))
	g.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 6, InstanceID: "stale", ParamsDigest: "d", Nonce: testNonce}))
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
		other.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 1, InstanceID: "forged", ParamsDigest: "d", Nonce: testNonce}))
	}()
	_, err := Echo(context.Background(), g.ap, 1, WithTimeout(300*time.Millisecond), WithRetries(0))
	if !errors.Is(err, ErrNoReply) {
		t.Errorf("err = %v, want ErrNoReply", err)
	}
}

// A reply of the expected instance with another nonce is ignored like a
// forgery, so a pod that took over the gateway address gets no answer accepted.
// The reply with the right nonce still counts.
func TestEchoWithNonceIgnoresOtherNonces(t *testing.T) {
	g := newFakeGateway(t)
	other := "ffeeddccbbaa99887766554433221100"
	done := make(chan error, 1)
	var reply *api.EchoReply
	go func() {
		var err error
		reply, err = Echo(context.Background(), g.ap, 7, WithNonce(testNonce, "inst"), WithTimeout(time.Second), WithRetries(0))
		done <- err
	}()
	_, from := g.read(t)
	g.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 7, InstanceID: "inst", ParamsDigest: "forged", Nonce: other}))
	g.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 7, InstanceID: "inst", ParamsDigest: "real", Nonce: testNonce}))
	if err := <-done; err != nil || reply.ParamsDigest != "real" {
		t.Fatalf("reply %+v, %v", reply, err)
	}

	g2 := newFakeGateway(t)
	go func() {
		_, from := g2.read(t)
		g2.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 1, InstanceID: "inst", ParamsDigest: "d", Nonce: other}))
	}()
	if _, err := Echo(context.Background(), g2.ap, 1, WithNonce(testNonce, "inst"), WithTimeout(300*time.Millisecond), WithRetries(0)); !errors.Is(err, ErrNoReply) {
		t.Errorf("err = %v, want ErrNoReply", err)
	}
}

// A restarted gateway has a new key and a new instance ID. Its reply passes with
// the nonce of the old one, so the caller can say hello again at once.
func TestEchoWithNonceLetsAnotherInstanceThrough(t *testing.T) {
	g := newFakeGateway(t)
	go func() {
		_, from := g.read(t)
		g.write(t, from, mustMarshal(t, &api.EchoReply{Seq: 1, InstanceID: "restarted", ParamsDigest: "d", Nonce: "ffeeddccbbaa99887766554433221100"}))
	}()
	r, err := Echo(context.Background(), g.ap, 1, WithNonce(testNonce, "inst"), WithTimeout(time.Second), WithRetries(0))
	if err != nil || r.InstanceID != "restarted" {
		t.Fatalf("reply %+v, %v", r, err)
	}
}
