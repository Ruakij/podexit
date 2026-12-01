// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"errors"
	"fmt"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"k8s.io/klog/v2"
)

// bindToDevice returns a dialer control function that binds the socket to the interface
// dev. The route lookup then considers only routes over dev, so a query fails while dev
// is down or missing instead of leaving over another interface. Binding a socket that
// is not bound yet needs no capability on Linux 5.7 and later. Older kernels require
// CAP_NET_RAW, which the gateway container does not have, so the bind fails with EPERM
// and every upstream query with it. The first EPERM is logged with that cause.
func bindToDevice(dev string) func(network, address string, c syscall.RawConn) error {
	var once sync.Once
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev)
		}); err != nil {
			return err
		}
		if errors.Is(serr, unix.EPERM) {
			serr = fmt.Errorf("bind to %s: %w, a kernel older than 5.7 requires CAP_NET_RAW for SO_BINDTODEVICE", dev, serr)
			once.Do(func() {
				klog.ErrorS(serr, "the upstream DNS queries cannot bind to the exit interface, so none is answered")
			})
		}
		return serr
	}
}
