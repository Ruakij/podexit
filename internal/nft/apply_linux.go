// SPDX-License-Identifier: GPL-3.0-only

package nft

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"k8s.io/klog/v2"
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
// namespace netnsFd in one netlink transaction, a negative fd is the namespace of
// the process. With a connection limit the same transaction brings the rules of
// table "inet podexit-limit" up to date. A kernel that cannot limit connections
// gets table "inet podexit" alone. No other table is touched.
//
// The limit must not change within a namespace: the kernel keeps the one an
// address was first counted with. It is a flag of the gateway pod.
func ApplyGateway(netnsFd int, spec GatewaySpec) error {
	rs, err := RenderGateway(spec)
	if err != nil {
		return err
	}
	if spec.ConnectionLimit == 0 {
		return Apply(netnsFd, rs)
	}
	apply := func(sets ...Ruleset) error { return Apply(netnsFd, sets...) }
	return applyLimited(apply, rs, renderGatewayLimit(spec))
}

var logNoLimit sync.Once

// applyLimited applies the gateway table together with the one of the connection
// limit. A kernel that lacks an expression of the latter answers ENOENT and
// refuses both. The gateway table goes in alone then, as the gateway would
// otherwise run without any firewall and the routed pods would lose egress.
func applyLimited(apply func(...Ruleset) error, table, limit Ruleset) error {
	refused := apply(table, limit)
	if !errors.Is(refused, unix.ENOENT) {
		return refused
	}
	// An ENOENT that the gateway table causes comes back here.
	if err := apply(table); err != nil {
		return err
	}
	logNoLimit.Do(func() {
		klog.ErrorS(refused, "running without the connection limit, one routed pod can fill the conntrack table: the kernel refuses it, load the module nft_connlimit on the node or set -connection-limit=0")
	})
	return nil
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

// Apply replaces the tables of the rule sets in the network namespace netnsFd in
// one netlink transaction. Readers of a rule set see either the old or the new
// table.
func Apply(netnsFd int, sets ...Ruleset) error {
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
	names := make([]string, len(sets))
	for i, rs := range sets {
		names[i] = rs.Name
		if err := compile(conn, rs); err != nil {
			return fmt.Errorf("nft: table %s: %w", rs.Name, err)
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("nft: apply table %s: %w", strings.Join(names, ", "), err)
	}
	return nil
}
