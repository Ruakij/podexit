// SPDX-License-Identifier: GPL-3.0-only

package addr

import (
	"encoding/json"
	"net/netip"
	"testing"
)

func TestFamilyText(t *testing.T) {
	b, err := json.Marshal([]Family{IPv4, IPv6})
	if err != nil || string(b) != `["ipv4","ipv6"]` {
		t.Fatalf("Marshal = %s, %v", b, err)
	}
	var got []Family
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 2 || got[0] != IPv4 || got[1] != IPv6 {
		t.Fatalf("Unmarshal = %v, %v", got, err)
	}
	if _, err := json.Marshal(Family(0)); err == nil {
		t.Error("marshalled the zero family")
	}
	for _, bad := range []string{`"ipv5"`, `""`, `"IPv4"`, `4`} {
		var f Family
		if err := json.Unmarshal([]byte(bad), &f); err == nil {
			t.Errorf("Unmarshal(%s) succeeded", bad)
		}
	}
}

func TestFamilyOf(t *testing.T) {
	tests := map[string]Family{"10.0.0.1": IPv4, "::ffff:10.0.0.1": IPv4, "fd00::1": IPv6}
	for s, want := range tests {
		if got := FamilyOf(netip.MustParseAddr(s)); got != want {
			t.Errorf("FamilyOf(%s) = %v, want %v", s, got, want)
		}
	}
	if FamilyOf(netip.Addr{}) != 0 {
		t.Error("zero Addr has a family")
	}
}
