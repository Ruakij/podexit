// SPDX-License-Identifier: GPL-3.0-only

package resolv

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []netip.Addr
		wantErr string
	}{
		{"kube-dns", "search ns.svc.cluster.local svc.cluster.local\nnameserver 10.43.0.10\noptions ndots:5\n", addrs("10.43.0.10"), ""},
		{"both families", "nameserver 10.43.0.10\nnameserver fd43::a\n", addrs("10.43.0.10", "fd43::a"), ""},
		{"comments and blanks", "# c\n\n; c\nnameserver 169.254.20.10 # node local\n  nameserver   10.43.0.10\t\n", addrs("169.254.20.10", "10.43.0.10"), ""},
		{"keyword only", "nameserver\nnameserverx 1.1.1.1\nnameserver 10.0.0.1\n", addrs("10.0.0.1"), ""},
		{"empty", "", nil, "no nameserver"},
		{"only search", "search a b\noptions ndots:5\n", nil, "no nameserver"},
		{"loopback v4", "nameserver 127.0.0.11\n", nil, "loopback"},
		{"loopback v4 later", "nameserver 10.43.0.10\nnameserver 127.0.0.53\n", nil, "loopback"},
		{"loopback v6", "nameserver ::1\n", nil, "loopback"},
		{"unspecified", "nameserver 0.0.0.0\n", nil, "unspecified"},
		{"name", "nameserver kube-dns\n", nil, "not an IP address"},
		{"zone", "nameserver fe80::1%eth0\n", nil, "not an IP address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(strings.NewReader(tt.in))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCaptureReadList(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "resolv.conf")
	dst := filepath.Join(dir, "nameservers")
	if err := os.WriteFile(src, []byte("search x\nnameserver 10.43.0.10\nnameserver fd43::a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Capture(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := ReadList(dst)
	if err != nil {
		t.Fatal(err)
	}
	if want := addrs("10.43.0.10", "fd43::a"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	if err := os.WriteFile(src, []byte("nameserver 127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Capture(src, filepath.Join(dir, "none")); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("capture of a loopback resolver: err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "none")); err == nil {
		t.Error("a failed capture left a file")
	}
	if err := Capture(filepath.Join(dir, "missing"), dst); err == nil {
		t.Error("capture of a missing resolv.conf succeeded")
	}
	if err := os.WriteFile(dst, []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadList(dst); err == nil {
		t.Error("an empty list was accepted")
	}
}
