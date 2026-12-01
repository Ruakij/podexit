// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// List is a flag value for a comma separated list. Entries are trimmed and empty
// entries dropped, so "" is the empty list. A later Set replaces the list.
type List []string

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// Set implements flag.Value.
func (l *List) Set(s string) error {
	*l = splitList(s)
	return nil
}

func (l *List) String() string {
	if l == nil {
		return ""
	}
	return strings.Join(*l, ",")
}

// RepeatedList is a flag value that can be given several times, each time with a
// comma separated list, and all values add up. A value that came from the
// environment is replaced by the first command-line value, so the flag wins over
// the environment.
type RepeatedList struct {
	Items []string
	// fromEnv is set by MarkDefault and cleared by the first Set after it.
	fromEnv bool
}

// Set implements flag.Value.
func (l *RepeatedList) Set(s string) error {
	if l.fromEnv {
		l.Items, l.fromEnv = nil, false
	}
	l.Items = append(l.Items, splitList(s)...)
	return nil
}

// MarkDefault tells the list that its current items are a default, such as the
// value of an environment variable, which the next Set replaces.
func (l *RepeatedList) MarkDefault() { l.fromEnv = true }

func (l *RepeatedList) String() string {
	if l == nil {
		return ""
	}
	return strings.Join(l.Items, ",")
}

// errList collects errors, so validation reports all of them at once.
type errList struct{ errs []error }

func (e *errList) addf(format string, a ...any) { e.errs = append(e.errs, fmt.Errorf(format, a...)) }

func (e *errList) add(err error) {
	if err != nil {
		e.errs = append(e.errs, err)
	}
}

func (e *errList) err() error { return errors.Join(e.errs...) }

// parsePrefix parses a prefix and requires it to be canonical: no host bits set
// and no IPv4-mapped IPv6 form.
func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid prefix %q", s)
	}
	if p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("prefix %q must be a plain IPv4 or IPv6 prefix", s)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("prefix %q has host bits set, want %s", s, p.Masked())
	}
	return p, nil
}

// parsePodCIDRIPv4 parses -pod-cidr-ipv4, the zero prefix if it is empty.
func parsePodCIDRIPv4(s string, errs *errList) netip.Prefix {
	if s == "" {
		return netip.Prefix{}
	}
	p, err := parsePrefix(s)
	switch {
	case err != nil:
		errs.addf("-pod-cidr-ipv4: %w", err)
	case !p.Addr().Is4():
		errs.addf("-pod-cidr-ipv4 %s is not an IPv4 prefix", p)
	default:
		return p
	}
	return netip.Prefix{}
}

// parsePodCIDRIPv6 parses -pod-cidr-ipv6, the zero prefix if it is empty.
func parsePodCIDRIPv6(s string, errs *errList) netip.Prefix {
	if s == "" {
		return netip.Prefix{}
	}
	p, err := parsePrefix(s)
	switch {
	case err != nil:
		errs.addf("-pod-cidr-ipv6: %w", err)
	case !p.Addr().Is6():
		errs.addf("-pod-cidr-ipv6 %s is not an IPv6 prefix", p)
	default:
		return p
	}
	return netip.Prefix{}
}

// parsePrefixes parses every entry of list, naming flag in the errors.
func parsePrefixes(flag string, list []string, errs *errList) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		p, err := parsePrefix(s)
		if err != nil {
			errs.addf("-%s: %w", flag, err)
			continue
		}
		out = append(out, p)
	}
	return out
}

// parseAddrs parses every entry of list as a plain IP address.
func parseAddrs(flag string, list []string, errs *errList) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		a, err := parseAddr(s)
		if err != nil {
			errs.addf("-%s: %w", flag, err)
			continue
		}
		out = append(out, a)
	}
	return out
}

func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q", s)
	}
	return a, nil
}

// parsePort parses a port number in 1..65535.
func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid port %q, want 1 to 65535", s)
	}
	return uint16(n), nil
}

func checkPort(flag string, n int, errs *errList) {
	if n < 1 || n > 65535 {
		errs.addf("-%s %d: port must be 1 to 65535", flag, n)
	}
}
