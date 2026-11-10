// SPDX-License-Identifier: GPL-3.0-only

// Package sysctl enables packet forwarding in the network namespace of the
// calling process.
package sysctl

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	ipv4Forward = "proc/sys/net/ipv4/ip_forward"
	ipv6Forward = "proc/sys/net/ipv6/conf/all/forwarding"
	ipv6Disable = "proc/sys/net/ipv6/conf/all/disable_ipv6"
)

// EnableForwarding turns on IPv4 and IPv6 forwarding below root, "/" on a host.
// A failure on IPv4 is an error, as the gateway cannot route without it. A host
// without IPv6 is not an error: the gateway then runs IPv4 only or fails its own
// family check, and the returned warnings say why IPv6 was skipped.
func EnableForwarding(root string) (warnings []string, err error) {
	if err := write(root, ipv4Forward); err != nil {
		return nil, fmt.Errorf("enable IPv4 forwarding: %w", err)
	}
	if disabled, err := ipv6Disabled(root); err != nil {
		return nil, fmt.Errorf("read IPv6 state: %w", err)
	} else if disabled {
		return []string{"IPv6 is disabled on this host, IPv6 forwarding stays off"}, nil
	}
	switch err := write(root, ipv6Forward); {
	case err == nil:
		return nil, nil
	case errors.Is(err, fs.ErrNotExist):
		return []string{"IPv6 is not available in this network namespace, IPv6 forwarding stays off"}, nil
	default:
		return nil, fmt.Errorf("enable IPv6 forwarding: %w", err)
	}
}

// write sets a sysctl file to 1 without creating it, so a missing file stays an
// error that callers can tell from a refused write.
func write(root, rel string) error {
	f, err := os.OpenFile(filepath.Join(root, rel), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteString("1\n"); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func ipv6Disabled(root string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(root, ipv6Disable))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// No IPv6 sysctl tree: write reports it.
		return false, nil
	case err != nil:
		return false, err
	}
	return strings.TrimSpace(string(b)) == "1", nil
}
