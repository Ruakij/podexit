// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux

package client

import "errors"

var errNeedsLinux = errors.New("client: the network setup needs Linux")

func newHost() (host, error) { return nil, errNeedsLinux }
