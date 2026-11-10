// SPDX-License-Identifier: GPL-3.0-only

package sysctl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func read(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestEnableForwarding(t *testing.T) {
	tests := []struct {
		name     string
		files    map[string]string
		wantErr  string
		wantWarn string
		wantV4   string
		wantV6   string
	}{
		{
			name:   "both families",
			files:  map[string]string{ipv4Forward: "0\n", ipv6Forward: "0\n", ipv6Disable: "0\n"},
			wantV4: "1", wantV6: "1",
		},
		{
			name:   "no disable_ipv6 file",
			files:  map[string]string{ipv4Forward: "0\n", ipv6Forward: "0\n"},
			wantV4: "1", wantV6: "1",
		},
		{
			name:     "ipv6 tree missing",
			files:    map[string]string{ipv4Forward: "0\n"},
			wantV4:   "1",
			wantWarn: "not available",
		},
		{
			name:     "ipv6 disabled",
			files:    map[string]string{ipv4Forward: "0\n", ipv6Forward: "0\n", ipv6Disable: "1\n"},
			wantV4:   "1",
			wantV6:   "0",
			wantWarn: "disabled",
		},
		{
			name:    "ipv4 missing",
			files:   map[string]string{ipv6Forward: "0\n"},
			wantErr: "enable IPv4 forwarding",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := tree(t, tt.files)
			warns, err := EnableForwarding(root)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantWarn == "" && len(warns) != 0 || tt.wantWarn != "" && (len(warns) != 1 || !strings.Contains(warns[0], tt.wantWarn)) {
				t.Errorf("warnings = %v, want %q", warns, tt.wantWarn)
			}
			if got := read(t, root, ipv4Forward); got != tt.wantV4 {
				t.Errorf("ip_forward = %q, want %q", got, tt.wantV4)
			}
			if tt.wantV6 != "" {
				if got := read(t, root, ipv6Forward); got != tt.wantV6 {
					t.Errorf("forwarding = %q, want %q", got, tt.wantV6)
				}
			}
		})
	}
}

func TestIPv6WriteRefusedIsAnError(t *testing.T) {
	// A directory in place of the file makes the open fail with something other
	// than ErrNotExist, as a read-only /proc/sys does.
	root := tree(t, map[string]string{ipv4Forward: "0\n"})
	if err := os.MkdirAll(filepath.Join(root, ipv6Forward), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := EnableForwarding(root); err == nil || !strings.Contains(err.Error(), "enable IPv6 forwarding") {
		t.Errorf("error = %v", err)
	}
}
