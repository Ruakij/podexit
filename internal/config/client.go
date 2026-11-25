// SPDX-License-Identifier: GPL-3.0-only

// Package config defines the flags of the podexit subcommands as typed structs. A
// struct registers its flags on a flag.FlagSet and checks them with Validate or
// Resolve, which report every structural error that needs no kernel at once.
// Environment variables are applied by the caller (see cmd/podexit/env.go).
package config

import (
	"flag"
	"net/netip"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// DefaultKeepaliveMisses is the number of missed echos that rebuild the tunnel.
const DefaultKeepaliveMisses = 2

// ClientArgs are the flags the client takes. The controller renders them into the
// sidecar arguments, and the gateway and the controller take the same flags to render
// the same arguments and so the same digest.
type ClientArgs struct {
	// GatewayName is the DNS name of the gateway, the headless Service, resolved at
	// the first kube-dns address.
	GatewayName string
	// DNSKubernetes are the kube-dns addresses of both families.
	DNSKubernetes List
	// LocalCIDRs are the cluster CIDRs the client keeps routes and lock holes for.
	LocalCIDRs List
	// KeepaliveMisses is the number of echos in a row that may be lost before the
	// client rebuilds the tunnel.
	KeepaliveMisses int
}

// Register adds the flags to fs, with the defaults as values.
func (c *ClientArgs) Register(fs *flag.FlagSet) {
	fs.StringVar(&c.GatewayName, "gateway", "", "DNS name of the gateway (headless Service), required")
	fs.Var(&c.DNSKubernetes, "dns-kubernetes", "comma separated kube-dns addresses of both families, required")
	fs.Var(&c.LocalCIDRs, "local-cidrs", "comma separated CIDRs that stay on the pod network and never enter the VPN, required")
	fs.IntVar(&c.KeepaliveMisses, "keepalive-misses", DefaultKeepaliveMisses, "echos in a row that may be lost before the tunnel is rebuilt")
}

// Args renders the flags as the arguments the controller puts on the client
// container, in a fixed order. The same input renders the same arguments.
func (c ClientArgs) Args() []string {
	return []string{
		"-gateway=" + c.GatewayName,
		"-dns-kubernetes=" + strings.Join(c.DNSKubernetes, ","),
		"-local-cidrs=" + strings.Join(c.LocalCIDRs, ","),
		"-keepalive-misses=" + strconv.Itoa(c.KeepaliveMisses),
	}
}

// ResolvedClientArgs holds the typed values of ClientArgs.
type ResolvedClientArgs struct {
	DNSKubernetes []netip.Addr
	LocalCIDRs    []netip.Prefix
}

func (c ClientArgs) resolve(errs *errList) ResolvedClientArgs {
	var r ResolvedClientArgs
	if c.GatewayName == "" {
		errs.addf("-gateway is required")
	} else if msgs := validation.IsDNS1123Subdomain(c.GatewayName); len(msgs) > 0 {
		errs.addf("-gateway %q is not a DNS name: %s", c.GatewayName, strings.Join(msgs, ", "))
	}
	if len(c.DNSKubernetes) == 0 {
		errs.addf("-dns-kubernetes is required")
	}
	r.DNSKubernetes = parseAddrs("dns-kubernetes", c.DNSKubernetes, errs)
	if len(c.LocalCIDRs) == 0 {
		errs.addf("-local-cidrs is required")
	}
	r.LocalCIDRs = parsePrefixes("local-cidrs", c.LocalCIDRs, errs)
	if c.KeepaliveMisses < 1 || c.KeepaliveMisses > 100 {
		errs.addf("-keepalive-misses %d: want 1 to 100", c.KeepaliveMisses)
	}
	return r
}

// Client is the flag set of `podexit client`.
type Client struct {
	ClientArgs
	// Probe makes the process a startup probe: it asks the running client whether
	// its first tunnel is up, and exits 0 if so. The other flags are not needed.
	Probe bool
}

// ProbeArg is the argument of the startup probe command.
const ProbeArg = "-probe"

// Register adds the flags to fs.
func (c *Client) Register(fs *flag.FlagSet) {
	c.ClientArgs.Register(fs)
	fs.BoolVar(&c.Probe, "probe", false, "check a running client and exit 0 once its first tunnel is up, used as startup probe")
}

// ResolvedClient holds the checked values of Client.
type ResolvedClient struct {
	Flags Client
	// Version is the version of the running binary, set by main. The client sends
	// it in the hello.
	Version string
	ResolvedClientArgs
}

// Resolve checks the flags and returns the typed values. With -probe nothing else
// is checked.
func (c Client) Resolve() (*ResolvedClient, error) {
	if c.Probe {
		return &ResolvedClient{Flags: c}, nil
	}
	var errs errList
	r := &ResolvedClient{Flags: c, ResolvedClientArgs: c.resolve(&errs)}
	if err := errs.err(); err != nil {
		return nil, err
	}
	return r, nil
}

// Validate checks the flags.
func (c Client) Validate() error {
	_, err := c.Resolve()
	return err
}
