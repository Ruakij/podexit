// SPDX-License-Identifier: GPL-3.0-only

// Package webhook is the admission webhook that injects the client sidecar.
package webhook

import (
	"context"
	"errors"

	"github.com/Ruakij/podexit/internal/config"
)

// ErrNotImplemented is returned until the component is built.
var ErrNotImplemented = errors.New("webhook: not implemented")

// Run serves the admission webhook until ctx ends.
func Run(ctx context.Context, cfg *config.ResolvedWebhook) error {
	_, _ = ctx, cfg
	return ErrNotImplemented
}
