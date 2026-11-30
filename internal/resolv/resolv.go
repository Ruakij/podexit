// SPDX-License-Identifier: GPL-3.0-only

// Package resolv reads the nameservers of a resolv.conf and hands them from the
// first init container of the gateway pod to the gateway. A VPN client container may
// rewrite /etc/resolv.conf, which all containers of the pod share, so the gateway
// takes the cluster DNS servers from a copy made before any VPN container runs.
package resolv

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
)

// Parse returns the nameserver addresses of a resolv.conf in file order. It fails
// without a nameserver and on a loopback or unspecified address, which a pod network
// namespace cannot use to reach the cluster DNS.
func Parse(r io.Reader) ([]netip.Addr, error) {
	var out []netip.Addr
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line, _, _ = strings.Cut(line, ";")
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil || a.Is4In6() || a.Zone() != "" {
			return nil, fmt.Errorf("nameserver %q is not an IP address", f[1])
		}
		out = append(out, a)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, check(out)
}

func check(list []netip.Addr) error {
	if len(list) == 0 {
		return errors.New("no nameserver found")
	}
	for _, a := range list {
		if a.IsLoopback() || a.IsUnspecified() {
			return fmt.Errorf("nameserver %s is a loopback or unspecified address, not the cluster DNS", a)
		}
	}
	return nil
}

// Capture copies the nameservers of the resolv.conf at src to dst, one per line.
func Capture(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	list, err := Parse(f)
	if err != nil {
		return fmt.Errorf("%s: %w", src, err)
	}
	var b strings.Builder
	for _, a := range list {
		b.WriteString(a.String())
		b.WriteByte('\n')
	}
	return os.WriteFile(dst, []byte(b.String()), 0o644)
}

// ReadList reads a file written by Capture.
func ReadList(path string) ([]netip.Addr, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var in strings.Builder
	for _, l := range strings.Fields(string(b)) {
		in.WriteString("nameserver " + l + "\n")
	}
	list, err := Parse(strings.NewReader(in.String()))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return list, nil
}
