// SPDX-License-Identifier: GPL-3.0-only

// Package control is the one dynamic exchange between the gateway and its clients:
// the gateway serves GET /v1/config on TCP 4790, and the client and the controller
// read it. The answer holds the configDigest and the wire digest of the gateway and
// the IPs of the gateway pod. Nothing else is negotiated, the rest of the tunnel configuration is
// static and part of the sidecar arguments.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"
)

const (
	// Port is the TCP port of the control server.
	Port = 4790
	// PathConfig is the only endpoint.
	PathConfig = "/v1/config"

	// maxResponse bounds what Fetch reads.
	maxResponse = 4 << 10
	// fetchTimeout bounds one Fetch.
	fetchTimeout = 3 * time.Second
)

// Config is the body of GET PathConfig.
type Config struct {
	// ConfigDigest is the digest of the shared configuration and the version of the
	// gateway, see config.Shared.
	ConfigDigest string `json:"configDigest"`
	// WireDigest is the digest of what clients and gateway must agree on to exchange
	// traffic, see config.ClientArgs.WireDigest. The clients check only this one.
	WireDigest string `json:"wireDigest"`
	// GatewayIPs are the pod IPs of the gateway that answered, the tunnel remote of
	// the clients.
	GatewayIPs []netip.Addr `json:"gatewayIPs"`
}

// fetchOptions are the settings of one Fetch.
type fetchOptions struct {
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// Option changes how Fetch connects.
type Option func(*fetchOptions)

// WithDialer replaces the dialer of the connection, for callers that connect from a
// particular network namespace.
func WithDialer(d func(ctx context.Context, network, address string) (net.Conn, error)) Option {
	return func(o *fetchOptions) { o.dial = d }
}

// HostPort joins an address and the control port.
func HostPort(a netip.Addr) string {
	return net.JoinHostPort(a.String(), strconv.Itoa(Port))
}

// Fetch reads GET PathConfig from the host and port target. It follows no
// redirect, accepts a 200 only and reads a bounded body.
func Fetch(ctx context.Context, target string, opts ...Option) (Config, error) {
	var o fetchOptions
	for _, opt := range opts {
		opt(&o)
	}
	tr := &http.Transport{
		DialContext:       o.dial,
		DisableKeepAlives: true,
		Proxy:             nil,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target+PathConfig, nil)
	if err != nil {
		return Config{}, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return Config{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Config{}, fmt.Errorf("the gateway answers %s", resp.Status)
	}
	var c Config
	// Unknown fields are accepted: a gateway of a newer release can add fields, and
	// the wire digest decides whether the client still works with it.
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&c); err != nil {
		return Config{}, fmt.Errorf("decode the config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Validate checks what every reader of the config relies on: a digest, and gateway
// IPs that are valid, at most one per family.
func (c Config) Validate() error {
	if c.ConfigDigest == "" {
		return errors.New("the config has no configDigest")
	}
	if c.WireDigest == "" {
		return errors.New("the config has no wireDigest")
	}
	if len(c.GatewayIPs) == 0 {
		return errors.New("the config has no gateway IP")
	}
	// At most one address per family bounds what a client retargets its lock to.
	var v4, v6 int
	for _, a := range c.GatewayIPs {
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.Zone() != "" || a.Is4In6() {
			return fmt.Errorf("the config has the invalid gateway IP %q", a)
		}
		if a.Is4() {
			v4++
		} else {
			v6++
		}
	}
	if v4 > 1 || v6 > 1 {
		return fmt.Errorf("the config has more than one gateway IP of a family: %v", c.GatewayIPs)
	}
	return nil
}
