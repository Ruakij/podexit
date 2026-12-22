// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestHealthServerClosesAnsweredConnections(t *testing.T) {
	h, err := newHealthServer("127.0.0.1:0", func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); h.run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	c, err := net.Dial("tcp", h.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err := io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: gateway\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// ReadAll returns without an error once the server closes the connection.
	if _, err := io.ReadAll(c); err != nil {
		t.Errorf("the connection stays open after the response: %v", err)
	}
}
