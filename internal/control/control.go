// SPDX-License-Identifier: GPL-3.0-only

// Package control carries the control protocol of package api over UDP: the
// server on the gateway answers hello and echo, the client functions send them.
//
// The server binds one socket per listen address instead of a wildcard, so a
// reply leaves with the address the request was sent to as its source and the
// client can verify it. It answers only the source of a request and keeps no
// state besides the rate limit buckets and counters.
package control

import (
	"net/netip"

	"github.com/Ruakij/podexit/internal/api"
)

// Handler answers the requests the server decodes. The gateway implements it
// from its watch cache. Both methods run on the read loop of a socket, so they
// must not block.
type Handler interface {
	// HandleHello answers a hello from src, the source address of the datagram
	// (unmapped, without zone). A nil result sends no reply.
	HandleHello(src netip.Addr, req *api.Hello) *api.HelloReply
	// HandleEcho answers an echo from src. The server copies the sequence number
	// of the request into the reply. A nil result sends no reply.
	HandleEcho(src netip.Addr, req *api.Echo) *api.EchoReply
}

// Stats are the counters of a server since its creation.
type Stats struct {
	// Received counts every datagram read.
	Received uint64
	// Malformed counts datagrams dropped for an invalid source, a size over
	// api.MaxDatagram, a content error, an unsupported version or a message type
	// that is not a request.
	Malformed uint64
	// RateLimited counts datagrams dropped by the per-source limit.
	RateLimited uint64
	// Answered counts replies written.
	Answered uint64
	// Unanswered counts valid requests without a reply: the handler returned nil
	// or an invalid reply, or the write failed.
	Unanswered uint64
}
