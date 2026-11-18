// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux

package gateway

import (
	"errors"

	"github.com/Ruakij/podexit/internal/config"
)

// systemDeps needs Linux: the tunnel devices, nftables and netlink are Linux only.
func systemDeps(*config.ResolvedGateway) (Deps, error) {
	return Deps{}, errors.New("the gateway needs Linux")
}
