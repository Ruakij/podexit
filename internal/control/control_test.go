// SPDX-License-Identifier: GPL-3.0-only

package control

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/api"
)

type fakeHandler struct {
	mu      sync.Mutex
	helloes []netip.Addr
	echoes  []netip.Addr
	// nilHello makes HandleHello return nil.
	nilHello bool
}

func (h *fakeHandler) counts() (hello, echo []netip.Addr) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]netip.Addr(nil), h.helloes...), append([]netip.Addr(nil), h.echoes...)
}

func okReply() *api.HelloReply {
	return &api.HelloReply{
		Status:       api.StatusOK,
		Pod:          api.Addrs{IPv4: netip.MustParseAddr("198.18.0.5")},
		Gateway:      api.Addrs{IPv4: netip.MustParseAddr("198.19.0.1")},
		Driver:       "fou",
		Outer:        addr.IPv4,
		Families:     []addr.Family{addr.IPv4},
		MTU:          1400,
		InstanceID:   "inst-1",
		ParamsDigest: "digest-1",
		Nonce:        testNonce,
	}
}

const testNonce = "00112233445566778899aabbccddeeff"

func (h *fakeHandler) HandleHello(src netip.Addr, _ *api.Hello) *api.HelloReply {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.helloes = append(h.helloes, src)
	if h.nilHello {
		return nil
	}
	return okReply()
}

func (h *fakeHandler) HandleEcho(src netip.Addr, _ *api.Echo) *api.EchoReply {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.echoes = append(h.echoes, src)
	// The wrong Seq on purpose: the server must overwrite it.
	return &api.EchoReply{Seq: 999, InstanceID: "inst-1", ParamsDigest: "digest-1", Nonce: testNonce, Families: []addr.Family{addr.IPv4}}
}

var loopback = netip.MustParseAddr("127.0.0.1")

// startServer runs a server on loopback and returns it with its address.
func startServer(t *testing.T, cfg ServerConfig, h Handler) (*Server, netip.AddrPort) {
	t.Helper()
	if cfg.InstanceID == "" {
		cfg.InstanceID = "inst-1"
	}
	s, err := NewServer(cfg, h)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetListen([]netip.AddrPort{netip.AddrPortFrom(loopback, 0)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
	return s, s.Addrs()[0]
}

func fast() []Option { return []Option{WithTimeout(200 * time.Millisecond), WithRetries(1)} }

func TestHelloAndEcho(t *testing.T) {
	h := &fakeHandler{}
	_, ap := startServer(t, ServerConfig{}, h)

	r, err := Hello(context.Background(), ap, "v1.2.3", fast()...)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != api.StatusOK || r.Driver != "fou" || r.InstanceID != "inst-1" {
		t.Errorf("reply = %+v", r)
	}
	e, err := Echo(context.Background(), ap, 41, fast()...)
	if err != nil {
		t.Fatal(err)
	}
	if e.Seq != 41 || e.ParamsDigest != "digest-1" {
		t.Errorf("echo reply = %+v", e)
	}
	if hs, es := h.counts(); len(hs) != 1 || hs[0] != loopback || len(es) != 1 {
		t.Errorf("handler saw hello %v echo %v", hs, es)
	}
}

func TestIPv6Loopback(t *testing.T) {
	s, err := NewServer(ServerConfig{InstanceID: "i"}, &fakeHandler{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetListen([]netip.AddrPort{netip.MustParseAddrPort("[::1]:0")}); err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Run(ctx) }()
	if _, err := Hello(ctx, s.Addrs()[0], "v", fast()...); err != nil {
		t.Fatal(err)
	}
}

// send writes data from a fresh socket and returns what comes back, nil when
// nothing arrives within wait.
func send(t *testing.T, to netip.AddrPort, data []byte, wait time.Duration) []byte {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.WriteToUDPAddrPort(data, to); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	n, _, err := c.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func TestMalformedDroppedAndCounted(t *testing.T) {
	h := &fakeHandler{}
	s, ap := startServer(t, ServerConfig{}, h)

	echoReply, _ := api.Marshal(&api.EchoReply{InstanceID: "x"})
	cases := map[string][]byte{
		"not json":      []byte("hello"),
		"empty":         {},
		"unknown type":  []byte(`{"v":1,"type":"nope"}`),
		"newer version": []byte(`{"v":99,"type":"hello","clientVersion":"v"}`),
		"unknown field": []byte(`{"v":1,"type":"echo","seq":1,"x":1}`),
		"bad hello":     []byte(`{"v":1,"type":"hello","clientVersion":""}`),
		"a reply":       echoReply,
		"oversized":     append([]byte(`{"v":1,"type":"echo","seq":1,"pad":"`), make([]byte, api.MaxDatagram)...),
	}
	for name, data := range cases {
		if got := send(t, ap, data, 50*time.Millisecond); got != nil {
			t.Errorf("%s: got a reply %q", name, got)
		}
	}
	st := s.Stats()
	if st.Malformed != uint64(len(cases)) || st.Received != st.Malformed || st.Answered != 0 {
		t.Errorf("stats = %+v, want %d malformed", st, len(cases))
	}
	if hs, es := h.counts(); len(hs)+len(es) != 0 {
		t.Error("handler called for malformed input")
	}
}

func TestStaleClientGetsStatus(t *testing.T) {
	h := &fakeHandler{}
	_, ap := startServer(t, ServerConfig{GatewayVersion: "gw-9"}, h)
	got := send(t, ap, []byte(`{"v":0,"type":"hello","clientVersion":"old"}`), time.Second)
	if got == nil {
		t.Fatal("no reply")
	}
	m, err := api.Unmarshal(got)
	if err != nil {
		t.Fatal(err)
	}
	r := m.(*api.HelloReply)
	if r.Status != api.StatusStale || r.GatewayVersion != "gw-9" || r.InstanceID != "inst-1" {
		t.Errorf("reply = %+v", r)
	}
	if hs, _ := h.counts(); len(hs) != 0 {
		t.Error("handler saw a hello below the minimum version")
	}
}

func TestHandlerNilSendsNothing(t *testing.T) {
	h := &fakeHandler{nilHello: true}
	s, ap := startServer(t, ServerConfig{}, h)
	b, _ := api.Marshal(&api.Hello{ClientVersion: "v"})
	if got := send(t, ap, b, 100*time.Millisecond); got != nil {
		t.Errorf("got reply %q", got)
	}
	if st := s.Stats(); st.Unanswered != 1 || st.Answered != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestReplyGoesToSourceOnly(t *testing.T) {
	_, ap := startServer(t, ServerConfig{}, &fakeHandler{})
	bystander, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer bystander.Close()
	b, _ := api.Marshal(&api.Hello{ClientVersion: "v"})
	if got := send(t, ap, b, time.Second); got == nil {
		t.Fatal("source got no reply")
	}
	_ = bystander.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, err := bystander.ReadFromUDPAddrPort(make([]byte, 1500)); err == nil {
		t.Errorf("bystander received %d bytes", n)
	}
}

func TestRateLimitPerSource(t *testing.T) {
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	s, ap := startServer(t, ServerConfig{Rate: 1, Burst: 3, now: clock}, &fakeHandler{})

	b, _ := api.Marshal(&api.Echo{Seq: 1})
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	roundtrip := func() bool {
		if _, err := conn.WriteToUDPAddrPort(b, ap); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		_, _, err := conn.ReadFromUDPAddrPort(make([]byte, 1500))
		return err == nil
	}
	answered := 0
	for range 5 {
		if roundtrip() {
			answered++
		}
	}
	if answered != 3 {
		t.Errorf("answered %d of 5, want the burst of 3", answered)
	}
	if st := s.Stats(); st.RateLimited != 2 {
		t.Errorf("stats = %+v", st)
	}
	mu.Lock()
	now = now.Add(2 * time.Second)
	mu.Unlock()
	if !roundtrip() {
		t.Error("no reply after the bucket refilled")
	}
}

func TestSetListenReconciles(t *testing.T) {
	s, err := NewServer(ServerConfig{InstanceID: "i"}, &fakeHandler{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	if err := s.SetListen([]netip.AddrPort{netip.AddrPortFrom(loopback, 0)}); err != nil {
		t.Fatal(err)
	}
	first := s.Addrs()
	if _, err := Hello(ctx, first[0], "v", fast()...); err != nil {
		t.Fatalf("socket opened during Run does not serve: %v", err)
	}
	// The same set keeps the socket, an empty one closes it.
	if err := s.SetListen(first); err != nil || s.Addrs()[0] != first[0] {
		t.Fatalf("unchanged set reopened the socket: %v %v", err, s.Addrs())
	}
	if err := s.SetListen(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Hello(ctx, first[0], "v", WithTimeout(50*time.Millisecond), WithRetries(0)); !errors.Is(err, ErrNoReply) {
		t.Errorf("closed socket answered: %v", err)
	}
	// An address that cannot be bound is reported, the others open.
	err = s.SetListen([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.77:4790"), netip.AddrPortFrom(loopback, 0)})
	if err == nil || len(s.Addrs()) != 1 {
		t.Errorf("err = %v, addrs = %v", err, s.Addrs())
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.SetListen(nil); !errors.Is(err, ErrClosed) {
		t.Errorf("SetListen after shutdown: %v", err)
	}
	if err := s.Run(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("second Run: %v", err)
	}
}

func TestNewServerRejects(t *testing.T) {
	if _, err := NewServer(ServerConfig{InstanceID: "i"}, nil); err == nil {
		t.Error("nil handler accepted")
	}
	if _, err := NewServer(ServerConfig{}, &fakeHandler{}); err == nil {
		t.Error("empty instance ID accepted")
	}
}
