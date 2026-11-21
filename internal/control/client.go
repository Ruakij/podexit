// SPDX-License-Identifier: GPL-3.0-only

package control

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/Ruakij/podexit/internal/api"
)

// Defaults of a client call: four sends, one second apart.
const (
	DefaultTimeout = time.Second
	DefaultRetries = 3
)

// ErrNoReply means no valid reply arrived from the queried address in time.
var ErrNoReply = errors.New("no valid reply")

type callOptions struct {
	timeout    time.Duration
	retries    int
	local      netip.Addr
	nonce      string
	instanceID string
	// checkNonce is set by WithNonce.
	checkNonce bool
}

// Option changes a client call.
type Option func(*callOptions)

// WithTimeout sets how long each attempt waits for a reply.
func WithTimeout(d time.Duration) Option { return func(o *callOptions) { o.timeout = d } }

// WithRetries sets the number of sends after the first. The request is sent again
// on the same socket, so a late reply to an earlier send still counts.
func WithRetries(n int) Option { return func(o *callOptions) { o.retries = n } }

// WithLocalAddr binds the socket to a local address. Without it the kernel picks
// the source address by route.
func WithLocalAddr(a netip.Addr) Option { return func(o *callOptions) { o.local = a } }

// WithNonce makes Echo ignore a reply of the gateway instance instanceID that
// carries another nonce than nonce, like a stray datagram. A pod that took over
// the gateway address cannot know the nonce, so it is heard as silence. A reply
// of another instance passes whatever its nonce is, because a restarted gateway
// has a new key and the caller answers it with a new hello. The comparison takes
// the same time for every wrong value.
func WithNonce(nonce, instanceID string) Option {
	return func(o *callOptions) { o.nonce, o.instanceID, o.checkNonce = nonce, instanceID, true }
}

// Hello asks the gateway at the pod IP and control port gateway for the tunnel
// parameters. It returns the reply whatever its status is, so the caller handles
// unknown, collision and stale. It fails with ErrNoReply when no valid reply from
// exactly gateway arrives within the attempts.
func Hello(ctx context.Context, gateway netip.AddrPort, clientVersion string, opts ...Option) (*api.HelloReply, error) {
	req := &api.Hello{ClientVersion: clientVersion}
	m, err := exchange(ctx, gateway, req, opts, func(m api.Message) bool {
		_, ok := m.(*api.HelloReply)
		return ok
	})
	if err != nil {
		return nil, fmt.Errorf("hello to %s: %w", gateway, err)
	}
	return m.(*api.HelloReply), nil
}

// Echo sends an echo with sequence number seq to the gateway tunnel address and
// returns the reply that carries the same sequence number.
func Echo(ctx context.Context, gateway netip.AddrPort, seq uint64, opts ...Option) (*api.EchoReply, error) {
	req := &api.Echo{Seq: seq}
	var o callOptions
	for _, f := range opts {
		f(&o)
	}
	m, err := exchange(ctx, gateway, req, opts, func(m api.Message) bool {
		r, ok := m.(*api.EchoReply)
		return ok && r.Seq == seq && (!o.checkNonce || r.InstanceID != o.instanceID || subtle.ConstantTimeCompare([]byte(r.Nonce), []byte(o.nonce)) == 1)
	})
	if err != nil {
		return nil, fmt.Errorf("echo to %s: %w", gateway, err)
	}
	return m.(*api.EchoReply), nil
}

// exchange sends req and returns the first datagram from gateway that decodes
// strictly and passes accept. The socket is unconnected and the source is
// compared by hand, so a datagram from any other address or port, whether a
// stray or a forgery, is ignored without ending the attempt.
func exchange(ctx context.Context, gateway netip.AddrPort, req api.Message, opts []Option, accept func(api.Message) bool) (api.Message, error) {
	o := callOptions{timeout: DefaultTimeout, retries: DefaultRetries}
	for _, f := range opts {
		f(&o)
	}
	if o.timeout <= 0 || o.retries < 0 {
		return nil, errors.New("timeout must be positive and retries not negative")
	}
	payload, err := api.Marshal(req)
	if err != nil {
		return nil, err
	}
	gw := netip.AddrPortFrom(gateway.Addr().Unmap(), gateway.Port())
	if !gw.IsValid() || gw.Port() == 0 {
		return nil, fmt.Errorf("invalid gateway address %s", gateway)
	}
	network := "udp4"
	if gw.Addr().Is6() {
		network = "udp6"
	}
	var laddr *net.UDPAddr
	if o.local.IsValid() {
		laddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(o.local, 0))
	}
	conn, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// A deadline in the past wakes a blocked read when ctx ends.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	buf := make([]byte, api.MaxDatagram+1)
	var last error
	for attempt := 0; attempt <= o.retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(o.timeout)
		if _, err := conn.WriteToUDPAddrPort(payload, gw); err != nil {
			last = err
			if err := sleepUntil(ctx, deadline); err != nil {
				return nil, err
			}
			continue
		}
		_ = conn.SetReadDeadline(deadline)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					last = err
					if err := sleepUntil(ctx, deadline); err != nil {
						return nil, err
					}
				}
				break
			}
			if from.Addr().Unmap().WithZone("") != gw.Addr().WithZone("") || from.Port() != gw.Port() || n > api.MaxDatagram {
				continue
			}
			m, err := api.Unmarshal(buf[:n])
			if err != nil {
				last = err
				continue
			}
			if accept(m) {
				return m, nil
			}
		}
	}
	if last != nil {
		return nil, fmt.Errorf("%w after %d attempts, last problem: %w", ErrNoReply, o.retries+1, last)
	}
	return nil, fmt.Errorf("%w after %d attempts", ErrNoReply, o.retries+1)
}

// sleepUntil waits for t or for ctx, so a failing send does not spin through the
// attempts.
func sleepUntil(ctx context.Context, t time.Time) error {
	timer := time.NewTimer(time.Until(t))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
