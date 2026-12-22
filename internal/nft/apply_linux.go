// SPDX-License-Identifier: GPL-3.0-only

package nft

import (
	"errors"
	"fmt"
	"sync"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
)

// applyMu serialises the transactions of this process. The kernel applies each
// batch atomically anyway, the lock keeps the build of two batches from
// interleaving on one netns.
var applyMu sync.Mutex

// bufferSize is the size of the netlink socket buffers. The batch is sent in one
// write, which the kernel refuses when it is larger than the send buffer, and the
// sets of many pods exceed the default size.
const bufferSize = 16 << 20

// ApplyGateway renders spec and replaces table "inet podexit" in the network
// namespace netnsFd in one netlink transaction, a negative fd is the namespace of the
// process. No other table is touched.
func ApplyGateway(netnsFd int, spec GatewaySpec) error {
	rs, err := RenderGateway(spec)
	if err != nil {
		return err
	}
	return Apply(netnsFd, rs)
}

// ApplyClient renders spec and replaces table "inet podexit-client" in the
// network namespace netnsFd in one netlink transaction. No other table is
// touched.
func ApplyClient(netnsFd int, spec ClientSpec) error {
	rs, err := RenderClient(spec)
	if err != nil {
		return err
	}
	return Apply(netnsFd, rs)
}

// Apply replaces the table of rs in the network namespace netnsFd in one netlink
// transaction. Readers of the rule set see either the old or the new table.
func Apply(netnsFd int, rs Ruleset) error {
	applyMu.Lock()
	defer applyMu.Unlock()

	opts := []nftables.ConnOption{nftables.WithSockOptions(func(c *netlink.Conn) error {
		return errors.Join(c.SetWriteBuffer(bufferSize), c.SetReadBuffer(bufferSize))
	})}
	if netnsFd >= 0 {
		opts = append(opts, nftables.WithNetNSFd(netnsFd))
	}
	conn, err := nftables.New(opts...)
	if err != nil {
		return fmt.Errorf("nft: open netlink: %w", err)
	}
	if err := compile(conn, rs); err != nil {
		return fmt.Errorf("nft: table %s: %w", rs.Name, err)
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nft: apply table %s: %w", rs.Name, err)
	}
	return nil
}
