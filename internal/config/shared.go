// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

const configDigestLength = 16

// Shared are the flags of everything injection related. The gateway and the
// controller take the same values: the chart renders one argument list to both, so
// the configDigest they compute is equal while they agree and differs as soon as
// one of them runs another configuration or version.
type Shared struct {
	ClientArgs
	// GatewayService is the DNS name of the ClusterIP Service of the gateway. The
	// controller resolves it for the cluster IPs it injects.
	GatewayService string
	// Image is the image of the injected client container.
	Image string
	// ClusterDomain is the cluster DNS domain. The controller renders it into the
	// search path of the routed pods.
	ClusterDomain string
}

// DefaultClusterDomain is the domain of a stock cluster.
const DefaultClusterDomain = "cluster.local"

// Register adds the flags to fs, with the defaults as values.
func (s *Shared) Register(fs *flag.FlagSet) {
	s.ClientArgs.Register(fs)
	fs.StringVar(&s.GatewayService, "gateway-service", "", "DNS name of the gateway Service, resolved by the controller for the cluster IPs it injects, required")
	fs.StringVar(&s.Image, "image", "", "image of the injected client container, required")
	fs.StringVar(&s.ClusterDomain, "cluster-domain", DefaultClusterDomain, "cluster DNS domain, rendered into the search path of the routed pods")
}

// Args renders every shared flag in a fixed order.
func (s Shared) Args() []string {
	return append(s.ClientArgs.Args(), "-gateway-service="+s.GatewayService, "-image="+s.Image, "-cluster-domain="+s.ClusterDomain)
}

// Digest identifies the shared configuration of a binary version: the gateway
// publishes it and the controller compares it with its own. A new release makes it
// differ, so every sidecar of the old release counts as stale.
func (s Shared) Digest(version string) string {
	h := sha256.New()
	fmt.Fprintf(h, "version:%d:%s\n", len(version), version)
	for _, a := range s.Args() {
		fmt.Fprintf(h, "%d:%s\n", len(a), a)
	}
	return hex.EncodeToString(h.Sum(nil))[:configDigestLength]
}

func (s Shared) resolve(errs *errList) ResolvedClientArgs {
	r := s.ClientArgs.resolve(errs)
	if s.GatewayService == "" {
		errs.addf("-gateway-service is required")
	} else if msgs := validation.IsDNS1123Subdomain(strings.TrimSuffix(s.GatewayService, ".")); len(msgs) > 0 {
		errs.addf("-gateway-service %q is not a DNS name: %s", s.GatewayService, strings.Join(msgs, ", "))
	}
	if s.Image == "" {
		errs.addf("-image is required")
	}
	if msgs := validation.IsDNS1123Subdomain(s.ClusterDomain); len(msgs) > 0 {
		errs.addf("-cluster-domain %q is not a DNS name: %s", s.ClusterDomain, strings.Join(msgs, ", "))
	}
	return r
}
