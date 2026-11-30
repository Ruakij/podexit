// SPDX-License-Identifier: GPL-3.0-only

package control

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, p Provider) string {
	t.Helper()
	ln, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewServer(p).Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return ln.Addr().String()
}

var want = Config{ConfigDigest: "0123456789abcdef", WireDigest: "fedcba9876543210", GatewayIPs: []netip.Addr{netip.MustParseAddr("10.42.0.9"), netip.MustParseAddr("fd42::9")}}

func TestFetch(t *testing.T) {
	target := serve(t, func() (Config, bool) { return want, true })
	got, err := Fetch(context.Background(), target)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
}

func TestFetchRefusesBadAnswers(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"not ready", want, false},
		{"no digest", Config{GatewayIPs: want.GatewayIPs}, true},
		{"no wire digest", Config{ConfigDigest: want.ConfigDigest, GatewayIPs: want.GatewayIPs}, true},
		{"no gateway", Config{ConfigDigest: want.ConfigDigest, WireDigest: want.WireDigest}, true},
		{"unspecified", Config{ConfigDigest: want.ConfigDigest, WireDigest: want.WireDigest, GatewayIPs: []netip.Addr{netip.IPv4Unspecified()}}, true},
		{"two of a family", Config{ConfigDigest: want.ConfigDigest, WireDigest: want.WireDigest, GatewayIPs: []netip.Addr{netip.MustParseAddr("10.42.0.9"), netip.MustParseAddr("10.42.0.10")}}, true},
		{"mapped", Config{ConfigDigest: want.ConfigDigest, WireDigest: want.WireDigest, GatewayIPs: []netip.Addr{netip.MustParseAddr("::ffff:10.42.0.9")}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := serve(t, func() (Config, bool) { return tt.cfg, tt.ok })
			if got, err := Fetch(context.Background(), target); err == nil {
				t.Errorf("accepted %+v", got)
			}
		})
	}
}

func raw(t *testing.T, target, request string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", target, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, request); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	return line
}

func TestServerHardening(t *testing.T) {
	target := serve(t, func() (Config, bool) { return want, true })
	for name, tt := range map[string]struct{ req, status string }{
		"get":         {"GET /v1/config HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "200"},
		"post":        {"POST /v1/config HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", "405"},
		"other path":  {"GET /v1/digest HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", "404"},
		"body":        {"GET /v1/config HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\nab", "400"},
		"huge header": {"GET /v1/config HTTP/1.1\r\nHost: x\r\nX: " + strings.Repeat("a", 8<<10) + "\r\nConnection: close\r\n\r\n", "431"},
	} {
		if got := raw(t, target, tt.req); !strings.Contains(got, tt.status) {
			t.Errorf("%s: status line %q, want %s", name, got, tt.status)
		}
	}
}

// A gateway of a newer release can add fields, the wire digest decides compatibility.
func TestFetchAcceptsUnknownFields(t *testing.T) {
	body := `{"configDigest":"0123456789abcdef","wireDigest":"fedcba9876543210","gatewayIPs":["10.42.0.9"],"extra":{"a":1}}`
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	got, err := Fetch(context.Background(), ln.Addr().String())
	if err != nil || got.WireDigest != "fedcba9876543210" {
		t.Errorf("got %+v, %v, want the config without the extra field", got, err)
	}
}

func TestFetchFollowsNoRedirect(t *testing.T) {
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/v1/config", http.StatusFound)
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	if _, err := Fetch(context.Background(), ln.Addr().String()); err == nil {
		t.Error("a redirect was accepted")
	}
}

func TestFetchRefusesOversized(t *testing.T) {
	for name, body := range map[string]string{
		"oversized": `{"configDigest":"` + strings.Repeat("a", 8<<10) + `","gatewayIPs":["10.42.0.9"]}`,
	} {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(ln) }()
		if _, err := Fetch(context.Background(), ln.Addr().String()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		_ = srv.Close()
	}
}

func TestHostPort(t *testing.T) {
	if got := HostPort(netip.MustParseAddr("fd43::5")); got != "[fd43::5]:4790" {
		t.Errorf("HostPort = %q", got)
	}
}

// An idle connection must not hold a slot: every answer closes its connection.
func TestServerClosesAfterOneRequest(t *testing.T) {
	target := serve(t, func() (Config, bool) { return want, true })
	c, err := net.DialTimeout("tcp", target, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, "GET /v1/config HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil || !strings.Contains(strings.ToLower(string(b)), "connection: close") {
		t.Errorf("the connection stays open after the answer: %v %q", err, b)
	}
}

// Connections beyond the cap wait in the kernel backlog until a slot is free.
func TestListenerCapsConnections(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := limitListener(inner, 2, 8)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewServer(func() (Config, bool) { return want, true }).Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	target := ln.Addr().String()
	var holders []net.Conn
	for range 2 {
		c, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		holders = append(holders, c)
	}
	defer func() {
		for _, c := range holders {
			_ = c.Close()
		}
	}()
	// Let the server accept both holders.
	time.Sleep(100 * time.Millisecond)

	c, err := net.DialTimeout("tcp", target, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "GET /v1/config HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if line, err := bufio.NewReader(c).ReadString('\n'); err == nil {
		t.Fatalf("answered beyond the cap: %q", line)
	}
	_ = holders[0].Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Errorf("after a slot is free: %q, %v", line, err)
	}
}

// One remote address holds at most perIP connections, further ones are closed at
// once, and they leave the global slots free.
func TestListenerCapsConnectionsPerRemoteIP(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := limitListener(inner, 100, 2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- NewServer(func() (Config, bool) { return want, true }).Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	target := ln.Addr().String()
	var holders []net.Conn
	for range 2 {
		c, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		holders = append(holders, c)
	}
	defer func() {
		for _, c := range holders {
			_ = c.Close()
		}
	}()
	time.Sleep(100 * time.Millisecond)

	ask := func() (string, error) {
		c, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, "GET /v1/config HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		return bufio.NewReader(c).ReadString('\n')
	}
	if line, err := ask(); err == nil {
		t.Fatalf("answered beyond the per address cap: %q", line)
	}
	_ = holders[0].Close()
	time.Sleep(100 * time.Millisecond)
	if line, err := ask(); err != nil || !strings.Contains(line, "200") {
		t.Errorf("after a slot of the address is free: %q, %v", line, err)
	}
}
