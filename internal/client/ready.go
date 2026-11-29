// SPDX-License-Identifier: GPL-3.0-only

package client

import (
	"errors"
	"fmt"
	"os"
)

// ReadyFile marks that the client has built its tunnel and read the gateway config.
// The startup probe is a second process, so the state lives in a file. The root
// file system of the container is read-only, but /dev/shm is a tmpfs mount of
// its own that stays writable. The container runtime may share it across a
// container restart, so the client removes the file when it starts.
const ReadyFile = "/dev/shm/podexit-client-ready"

// ErrNotReady is the result of Probe while the client has not marked itself ready.
var ErrNotReady = errors.New("the client has not built its tunnel yet")

// Probe is the startup probe: it returns nil once the running client marked
// itself ready. It makes no network call.
func Probe() error { return probeFile(ReadyFile) }

func probeFile(path string) error {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotReady
		}
		return fmt.Errorf("read the ready state: %w", err)
	}
	return nil
}

// clearReady removes the mark. A missing file is fine.
func clearReady(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear the ready state: %w", err)
	}
	return nil
}

// markReady creates the file in one step, so the probe never sees a partial one.
func markReady(path string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte("ready\n"), 0o644); err != nil {
		return fmt.Errorf("write the ready state: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write the ready state: %w", err)
	}
	return nil
}
