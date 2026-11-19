// SPDX-License-Identifier: GPL-3.0-only

// Package annot parses and validates the pod annotations under
// podexit.ruakij.github.io/. The webhook rejects a pod with an invalid annotation
// at admission, the gateway reads the annotations live from its pod watch.
package annot

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/Ruakij/podexit/internal/addr"
)

// Prefix is the common prefix of all podexit annotation keys.
const Prefix = "podexit.ruakij.github.io/"

const (
	// KeyPorts lists inbound forwards from the VPN interface: "tcp/6517,udp/6517".
	KeyPorts = Prefix + "ports"
	// KeyIPv4 and KeyIPv6 set a static tunnel address from the static range.
	KeyIPv4 = Prefix + "ipv4"
	KeyIPv6 = Prefix + "ipv6"
	// KeyPeers says who may reach this pod through the tunnel.
	KeyPeers = Prefix + "peers"
	// KeyFamilies lists the inner families the pod routes: "ipv4", "ipv6" or both.
	KeyFamilies = Prefix + "families"
	// KeyInjected is the render digest, set by the webhook.
	KeyInjected = Prefix + "injected"
	// KeyAdmitted is the Hash of the pod author annotations at admission, set by the
	// webhook. The gateway honours static addresses and peers only while the
	// annotations still hash to it.
	KeyAdmitted = Prefix + "admitted"
)

var knownKeys = map[string]bool{
	KeyPorts: true, KeyIPv4: true, KeyIPv6: true, KeyPeers: true, KeyFamilies: true, KeyInjected: true, KeyAdmitted: true,
}

// maxInjected bounds the length of the digest value, which is hex.
const maxInjected = 128

// Annotations is the parsed form of the podexit annotations of one pod. A field
// whose annotation is absent or invalid is zero.
type Annotations struct {
	// Ports are the requested inbound forwards. Only -forward-allow grants them.
	Ports []Port
	// IPv4 and IPv6 are static tunnel addresses, zero if not set.
	IPv4, IPv6 netip.Addr
	// Families are the inner families the pod routes. Nil: both.
	Families []addr.Family
	// Peers is who may reach the pod. Zero: the -peer-traffic scope applies.
	Peers Peers
	// Injected is the digest the webhook stamped, empty if none.
	Injected string
	// Admitted is the annotation hash the webhook stamped, empty if none.
	Admitted string
}

// Routes reports whether the pod routes inner family f.
func (a Annotations) Routes(f addr.Family) bool {
	if a.Families == nil {
		return true
	}
	for _, x := range a.Families {
		if x == f {
			return true
		}
	}
	return false
}

// Static returns the static tunnel address of family f, zero if not set.
func (a Annotations) Static(f addr.Family) netip.Addr {
	switch f {
	case addr.IPv4:
		return a.IPv4
	case addr.IPv6:
		return a.IPv6
	}
	return netip.Addr{}
}

// Parse reads the podexit annotations out of the annotations of a pod and
// validates them against the addressing config cfg (static addresses must lie in
// the static range, families must be on). It returns every error found, joined, and
// the fields that parsed. A caller that keeps running on an error (the gateway)
// must treat a missing field as the restrictive choice: no forwards, no peers.
// Unknown annotation keys under Prefix are errors, since a typo would silently
// disable the setting.
func Parse(annotations map[string]string, cfg addr.Config) (Annotations, error) {
	var (
		out  Annotations
		errs []error
	)
	fail := func(key string, err error) { errs = append(errs, fmt.Errorf("annotation %s: %w", key, err)) }

	keys := make([]string, 0, len(annotations))
	for k := range annotations {
		if strings.HasPrefix(k, Prefix) && !knownKeys[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		fail(k, errors.New("unknown annotation"))
	}

	if v, ok := annotations[KeyPorts]; ok {
		ports, err := ParsePorts(v, ",")
		if err != nil {
			fail(KeyPorts, err)
		} else {
			out.Ports = ports
		}
	}
	if v, ok := annotations[KeyFamilies]; ok {
		fams, err := parseFamilies(v, cfg)
		if err != nil {
			fail(KeyFamilies, err)
		} else {
			out.Families = fams
		}
	}
	for _, f := range addr.Families {
		key := KeyIPv4
		if f == addr.IPv6 {
			key = KeyIPv6
		}
		v, ok := annotations[key]
		if !ok {
			continue
		}
		a, err := parseStatic(v, f, cfg)
		switch {
		case err != nil:
			fail(key, err)
		case !out.Routes(f):
			fail(key, fmt.Errorf("%s is not in the families annotation", f))
		default:
			if f == addr.IPv4 {
				out.IPv4 = a
			} else {
				out.IPv6 = a
			}
		}
	}
	if v, ok := annotations[KeyPeers]; ok {
		p, err := ParsePeers(v)
		if err != nil {
			fail(KeyPeers, err)
		} else {
			out.Peers = p
		}
	}
	if v, ok := annotations[KeyInjected]; ok {
		if v == "" || len(v) > maxInjected {
			fail(KeyInjected, fmt.Errorf("must be 1 to %d bytes", maxInjected))
		} else {
			out.Injected = v
		}
	}
	if v, ok := annotations[KeyAdmitted]; ok {
		if v == "" || len(v) > maxInjected {
			fail(KeyAdmitted, fmt.Errorf("must be 1 to %d bytes", maxInjected))
		} else {
			out.Admitted = v
		}
	}
	return out, errors.Join(errs...)
}

// Hash digests the annotations a pod author sets: every key under Prefix except the
// two the webhook stamps. Key and value are length prefixed, so no two sets share
// a hash by concatenation.
func Hash(annotations map[string]string) string {
	keys := make([]string, 0, len(annotations))
	for k := range annotations {
		if strings.HasPrefix(k, Prefix) && k != KeyInjected && k != KeyAdmitted {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%d:%s=%d:%s\n", len(k), k, len(annotations[k]), annotations[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:hashLength]
}

// hashLength is the number of hex characters of a Hash, 128 bits.
const hashLength = 32

// parseFamilies parses "ipv4", "ipv6" or "ipv4,ipv6" in any order.
func parseFamilies(s string, cfg addr.Config) ([]addr.Family, error) {
	var out []addr.Family
	seen := map[addr.Family]bool{}
	for _, part := range strings.Split(s, ",") {
		f, err := addr.ParseFamily(strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		if seen[f] {
			return nil, fmt.Errorf("family %s listed twice", f)
		}
		if !cfg.Has(f) {
			return nil, fmt.Errorf("the %s tunnel is off", f)
		}
		seen[f] = true
		out = append(out, f)
	}
	// Normalised order, so the same set always reads the same.
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// parseStatic parses a static tunnel address of family f and checks the range.
func parseStatic(s string, f addr.Family, cfg addr.Config) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid address %q", s)
	}
	if addr.FamilyOf(a) != f || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q is not a plain %s address", s, f)
	}
	if !cfg.Has(f) {
		return netip.Addr{}, fmt.Errorf("the %s tunnel is off", f)
	}
	if !cfg.IsStatic(a) {
		first, last, _ := cfg.StaticRange(f)
		return netip.Addr{}, fmt.Errorf("%s is outside the static range %s - %s", a, first, last)
	}
	return a, nil
}
