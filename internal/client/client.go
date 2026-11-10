// SPDX-License-Identifier: GPL-3.0-only

// Package client is the client sidecar.
package client

import (
	"context"
	"errors"

	"github.com/Ruakij/podexit/internal/config"
)

// ErrNotImplemented is returned until the component is built.
var ErrNotImplemented = errors.New("client: not implemented")

// Run runs the client sidecar until ctx ends.
func Run(ctx context.Context, cfg *config.ResolvedClient) error {
	_, _ = ctx, cfg
	return ErrNotImplemented
}
