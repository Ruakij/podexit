// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux

package dns

import (
	"errors"
	"syscall"
)

// bindToDevice fails every dial, so a query never leaves over an unbound socket.
func bindToDevice(string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errors.New("binding a socket to an interface needs Linux")
	}
}
