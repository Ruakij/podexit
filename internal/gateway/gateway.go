// SPDX-License-Identifier: GPL-3.0-only

// Package gateway is the gateway agent.
package gateway

import (
	"context"
	"errors"

	"github.com/Ruakij/podexit/internal/config"
)

// ErrNotImplemented is returned until the component is built.
var ErrNotImplemented = errors.New("gateway: not implemented")

// Run runs the gateway agent until ctx ends.
func Run(ctx context.Context, cfg *config.ResolvedGateway) error {
	_, _ = ctx, cfg
	return ErrNotImplemented
}
