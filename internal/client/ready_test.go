// SPDX-License-Identifier: GPL-3.0-only

package client

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestReadyState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ready")
	if err := probeFile(p); !errors.Is(err, ErrNotReady) {
		t.Fatalf("probe before = %v, want ErrNotReady", err)
	}
	if err := clearReady(p); err != nil {
		t.Fatalf("clear of a missing mark: %v", err)
	}
	if err := markReady(p); err != nil {
		t.Fatal(err)
	}
	if err := probeFile(p); err != nil {
		t.Fatalf("probe after mark = %v", err)
	}
	if err := markReady(p); err != nil {
		t.Fatalf("mark twice: %v", err)
	}
	if err := clearReady(p); err != nil {
		t.Fatal(err)
	}
	if err := probeFile(p); !errors.Is(err, ErrNotReady) {
		t.Fatalf("probe after clear = %v", err)
	}
}
