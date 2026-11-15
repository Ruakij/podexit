// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux

package exit

import (
	"context"
	"errors"
)

// Watcher needs Linux.
type Watcher struct{}

var errNeedsLinux = errors.New("exit watching needs Linux")

// New needs Linux.
func New(Config) (*Watcher, error) { return nil, errNeedsLinux }

// State needs Linux.
func (*Watcher) State() State { return State{} }

// Events needs Linux.
func (*Watcher) Events() <-chan Event { return nil }

// Run needs Linux.
func (*Watcher) Run(context.Context) error { return errNeedsLinux }

// Close needs Linux.
func (*Watcher) Close() {}
