// SPDX-License-Identifier: GPL-3.0-only

//go:build linux

package nft

import "testing"

func TestParseIfName(t *testing.T) {
	if b, err := parseIfName("eth0"); err != nil || len(b) != 16 || string(b[:4]) != "eth0" {
		t.Errorf("eth0: %v, %v", b, err)
	}
	for _, name := range []string{"", "0123456789abcdef"} {
		if _, err := parseIfName(name); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}
