// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// bindToDevice returns a dialer control function that binds the socket to the interface
// dev. The route lookup then considers only routes over dev, so a query fails while dev
// is down or missing instead of leaving over another interface. Binding a socket that
// is not bound yet needs no capability on Linux 5.7 and later.
func bindToDevice(dev string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev)
		}); err != nil {
			return err
		}
		return serr
	}
}
