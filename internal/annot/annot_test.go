// SPDX-License-Identifier: GPL-3.0-only

package annot

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Ruakij/podexit/internal/addr"
)

func testCfg(t *testing.T) addr.Config {
	t.Helper()
	c, err := addr.New(netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fd00:172:16::/64"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParsePort(t *testing.T) {
	tests := []struct {
		in      string
		want    Port
		wantErr string
	}{
		{in: "tcp/6517", want: Port{TCP, 6517, 0}},
		{in: "udp/6517", want: Port{UDP, 6517, 0}},
		{in: "tcp/8080@6", want: Port{TCP, 8080, addr.IPv6}},
		{in: "udp/53@4", want: Port{UDP, 53, addr.IPv4}},
		{in: "tcp/1", want: Port{TCP, 1, 0}},
		{in: "tcp/65535", want: Port{TCP, 65535, 0}},
		{in: "tcp/0", wantErr: "1 to 65535"},
		{in: "tcp/65536", wantErr: "1 to 65535"},
		{in: "tcp/-1", wantErr: "1 to 65535"},
		{in: "tcp/080", wantErr: "1 to 65535"},
		{in: "tcp/x", wantErr: "1 to 65535"},
		{in: "tcp/", wantErr: "1 to 65535"},
		{in: "sctp/80", wantErr: "tcp or udp"},
		{in: "TCP/80", wantErr: "tcp or udp"},
		{in: "80", wantErr: "want <tcp|udp>"},
		{in: "tcp/80@5", wantErr: "@4 or @6"},
		{in: "tcp/80@", wantErr: "@4 or @6"},
		{in: "", wantErr: "want <tcp|udp>"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParsePort(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ParsePort(%q) error = %v, want it to contain %q", tt.in, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("ParsePort(%q) = %v, %v, want %v", tt.in, got, err, tt.want)
			}
			if got.String() != tt.in {
				t.Errorf("String() = %q, want %q", got.String(), tt.in)
			}
		})
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("tcp/6517, udp/6517,tcp/8080@6", ",")
	want := []Port{{TCP, 6517, 0}, {UDP, 6517, 0}, {TCP, 8080, addr.IPv6}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := ParsePorts("tcp/6517+udp/6517", "+"); err != nil || len(got) != 2 {
		t.Errorf("plus separator: %v, %v", got, err)
	}
	for in, wantErr := range map[string]string{
		"":                     "no ports",
		"  ":                   "no ports",
		"tcp/1,,tcp/2":         "want <tcp|udp>",
		"tcp/80,tcp/80":        "overlaps",
		"tcp/80,tcp/80@6":      "overlaps",
		"tcp/80@4,tcp/80":      "overlaps",
		"tcp/80@6,tcp/80@6":    "overlaps",
		"tcp/1,udp/70000,x/y":  "x/y",
		"tcp/6517+udp/6517":    "1 to 65535", // wrong separator for the annotation
		"tcp/80,tcp/70000,bad": "bad",
	} {
		if _, err := ParsePorts(in, ","); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Errorf("ParsePorts(%q) error = %v, want it to contain %q", in, err, wantErr)
		}
	}
	if _, err := ParsePorts("tcp/80,udp/80,tcp/80@6", ","); err == nil {
		t.Error("overlap tcp/80 and tcp/80@6 accepted")
	}
	if _, err := ParsePorts("tcp/80@4,tcp/80@6,udp/80", ","); err != nil {
		t.Errorf("disjoint families rejected: %v", err)
	}
}

func TestPortWithin(t *testing.T) {
	both := Port{TCP, 80, 0}
	v6 := Port{TCP, 80, addr.IPv6}
	v4 := Port{TCP, 80, addr.IPv4}
	tests := []struct {
		name    string
		p       Port
		allowed []Port
		want    bool
	}{
		{"exact both", both, []Port{both}, true},
		{"v6 within both", v6, []Port{both}, true},
		{"both needs both", both, []Port{v6}, false},
		{"both covered by two", both, []Port{v4, v6}, true},
		{"other proto", both, []Port{{UDP, 80, 0}}, false},
		{"other number", both, []Port{{TCP, 81, 0}}, false},
		{"v4 not within v6", v4, []Port{v6}, false},
		{"empty", both, nil, false},
	}
	for _, tt := range tests {
		if got := tt.p.Within(tt.allowed); got != tt.want {
			t.Errorf("%s: Within = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestParse(t *testing.T) {
	cfg := testCfg(t)
	got, err := Parse(map[string]string{
		KeyPorts:    "tcp/6517,udp/6517,tcp/8080@6",
		KeyIPv4:     "198.19.0.20",
		KeyIPv6:     "fd00:172:16::20",
		KeyFamilies: "ipv6,ipv4",
		KeyPeers:    "vpn/sonarr,vpn/radarr-0",
		KeyInjected: "abcd1234",
		"other/key": "ignored",
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := Annotations{
		Ports:    []Port{{TCP, 6517, 0}, {UDP, 6517, 0}, {TCP, 8080, addr.IPv6}},
		IPv4:     netip.MustParseAddr("198.19.0.20"),
		IPv6:     netip.MustParseAddr("fd00:172:16::20"),
		Families: []addr.Family{addr.IPv4, addr.IPv6},
		Peers:    Peers{Entries: []PeerEntry{{"vpn", "sonarr"}, {"vpn", "radarr-0"}}},
		Injected: "abcd1234",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if !got.Routes(addr.IPv4) || got.Static(addr.IPv6) != want.IPv6 {
		t.Error("accessors disagree")
	}
}

func TestParseEmpty(t *testing.T) {
	got, err := Parse(nil, testCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, Annotations{}) || !got.Routes(addr.IPv4) || !got.Routes(addr.IPv6) || !got.Peers.IsZero() {
		t.Errorf("got %+v", got)
	}
}

func TestParseErrors(t *testing.T) {
	cfg := testCfg(t)
	v6only, err := addr.New(netip.Prefix{}, netip.Prefix{}, netip.MustParsePrefix("fd00:172:16::/64"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		cfg  addr.Config
		in   map[string]string
		want string
	}{
		{"ports syntax", cfg, map[string]string{KeyPorts: "tcp/x"}, KeyPorts},
		{"ipv4 not an address", cfg, map[string]string{KeyIPv4: "nope"}, "invalid address"},
		{"ipv4 is v6", cfg, map[string]string{KeyIPv4: "fd00:172:16::20"}, "plain ipv4"},
		{"ipv6 is v4", cfg, map[string]string{KeyIPv6: "198.19.0.20"}, "plain ipv6"},
		{"ipv4 mapped", cfg, map[string]string{KeyIPv6: "::ffff:198.19.0.20"}, "plain ipv6"},
		{"ipv4 outside static range", cfg, map[string]string{KeyIPv4: "198.18.0.20"}, "outside the static range 198.19.0.2 - 198.19.255.254"},
		{"ipv4 is the gateway", cfg, map[string]string{KeyIPv4: "198.19.0.1"}, "outside the static range"},
		{"ipv4 is broadcast", cfg, map[string]string{KeyIPv4: "198.19.255.255"}, "outside the static range"},
		{"ipv6 is the gateway", cfg, map[string]string{KeyIPv6: "fd00:172:16::1"}, "outside the static range"},
		{"ipv6 hashed range", cfg, map[string]string{KeyIPv6: "fd00:172:16::1:0"}, "outside the static range"},
		{"ipv6 other prefix", cfg, map[string]string{KeyIPv6: "fd00:172:17::20"}, "outside the static range"},
		{"ipv4 with v4 tunnel off", v6only, map[string]string{KeyIPv4: "198.19.0.20"}, "tunnel is off"},
		{"family with tunnel off", v6only, map[string]string{KeyFamilies: "ipv4"}, "tunnel is off"},
		{"families unknown", cfg, map[string]string{KeyFamilies: "ipv5"}, "invalid family"},
		{"families empty", cfg, map[string]string{KeyFamilies: ""}, "invalid family"},
		{"families duplicate", cfg, map[string]string{KeyFamilies: "ipv4,ipv4"}, "twice"},
		{"static address of an unrouted family", cfg, map[string]string{KeyFamilies: "ipv6", KeyIPv4: "198.19.0.20"}, "not in the families annotation"},
		{"peers unknown scope", cfg, map[string]string{KeyPeers: "everyone"}, "invalid peer scope"},
		{"peers mixed", cfg, map[string]string{KeyPeers: "workload,vpn/a"}, "cannot be mixed"},
		{"peers bad namespace", cfg, map[string]string{KeyPeers: "Vpn/a"}, "invalid namespace"},
		{"peers bad name", cfg, map[string]string{KeyPeers: "vpn/A_b"}, "invalid name"},
		{"peers empty", cfg, map[string]string{KeyPeers: ""}, "empty"},
		{"injected empty", cfg, map[string]string{KeyInjected: ""}, "1 to 128"},
		{"injected too long", cfg, map[string]string{KeyInjected: strings.Repeat("a", 129)}, "1 to 128"},
		{"unknown key", cfg, map[string]string{Prefix + "port": "tcp/80"}, "unknown annotation"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.in, tt.cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse() error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseReportsEveryErrorAndKeepsGoodFields(t *testing.T) {
	got, err := Parse(map[string]string{
		KeyPorts:        "tcp/x",
		KeyIPv4:         "1.2.3.4",
		KeyPeers:        "cluster",
		Prefix + "typo": "1",
	}, testCfg(t))
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{KeyPorts, KeyIPv4, Prefix + "typo"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %s", err, want)
		}
	}
	if got.Peers.Scope != ScopeCluster || got.Ports != nil || got.IPv4.IsValid() {
		t.Errorf("got %+v", got)
	}
}

func TestParsePeers(t *testing.T) {
	for _, sc := range []Scope{ScopeNone, ScopeWorkload, ScopeNamespace, ScopeCluster} {
		got, err := ParsePeers(string(sc))
		if err != nil || got.Scope != sc || got.Entries != nil || got.IsZero() {
			t.Errorf("ParsePeers(%s) = %+v, %v", sc, got, err)
		}
	}
	got, err := ParsePeers(" vpn/sonarr , media/radarr-0 ")
	if err != nil || got.Scope != "" || len(got.Entries) != 2 || got.Entries[1] != (PeerEntry{"media", "radarr-0"}) {
		t.Errorf("entries: %+v, %v", got, err)
	}
	if got.Entries[0].String() != "vpn/sonarr" {
		t.Errorf("String() = %s", got.Entries[0])
	}
}

func TestScopeOrder(t *testing.T) {
	order := []Scope{ScopeNone, ScopeWorkload, ScopeNamespace, ScopeCluster}
	for i, a := range order {
		for j, b := range order {
			if got := a.WiderThan(b); got != (i > j) {
				t.Errorf("%s.WiderThan(%s) = %v", a, b, got)
			}
			want := a
			if j < i {
				want = b
			}
			if got := a.Narrower(b); got != want {
				t.Errorf("%s.Narrower(%s) = %s, want %s", a, b, got, want)
			}
		}
	}
}

func pod(ns, name string, labels map[string]string, owner *metav1.OwnerReference) *corev1.Pod {
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels}}
	if owner != nil {
		p.OwnerReferences = []metav1.OwnerReference{*owner}
	}
	return p
}

func controller(kind, name string) *metav1.OwnerReference {
	yes := true
	return &metav1.OwnerReference{Kind: kind, Name: name, Controller: &yes}
}

func TestWorkloadOf(t *testing.T) {
	notController := &metav1.OwnerReference{Kind: "ReplicaSet", Name: "x-abc"}
	tests := []struct {
		name   string
		pod    *corev1.Pod
		want   Workload
		wantOK bool
	}{
		{"deployment pod", pod("vpn", "sonarr-7d9f-xk2", map[string]string{"pod-template-hash": "7d9f"}, controller("ReplicaSet", "sonarr-7d9f")), Workload{"Deployment", "vpn", "sonarr"}, true},
		{"deployment name with dashes", pod("vpn", "my-app-v2-5b-xk2", map[string]string{"pod-template-hash": "5b"}, controller("ReplicaSet", "my-app-v2-5b")), Workload{"Deployment", "vpn", "my-app-v2"}, true},
		{"replicaset without hash label", pod("vpn", "rs-1", nil, controller("ReplicaSet", "rs")), Workload{"ReplicaSet", "vpn", "rs"}, true},
		{"replicaset name lacks the hash", pod("vpn", "rs-1", map[string]string{"pod-template-hash": "zzz"}, controller("ReplicaSet", "rs")), Workload{"ReplicaSet", "vpn", "rs"}, true},
		{"replicaset name is only the hash", pod("vpn", "p", map[string]string{"pod-template-hash": "zzz"}, controller("ReplicaSet", "-zzz")), Workload{"ReplicaSet", "vpn", "-zzz"}, true},
		{"statefulset", pod("vpn", "qbittorrent-0", nil, controller("StatefulSet", "qbittorrent")), Workload{"StatefulSet", "vpn", "qbittorrent"}, true},
		{"daemonset", pod("vpn", "d-x", nil, controller("DaemonSet", "d")), Workload{"DaemonSet", "vpn", "d"}, true},
		{"job", pod("vpn", "j-x", nil, controller("Job", "j")), Workload{"Job", "vpn", "j"}, true},
		{"no owner", pod("vpn", "bare", nil, nil), Workload{}, false},
		{"owner that is not the controller", pod("vpn", "x", nil, notController), Workload{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := WorkloadOf(tt.pod)
			if ok != tt.wantOK || got != tt.want {
				t.Errorf("WorkloadOf() = %v, %v, want %v, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestRolloutIsOneWorkload(t *testing.T) {
	old := pod("vpn", "app-aaa-1", map[string]string{"pod-template-hash": "aaa"}, controller("ReplicaSet", "app-aaa"))
	nw := pod("vpn", "app-bbb-1", map[string]string{"pod-template-hash": "bbb"}, controller("ReplicaSet", "app-bbb"))
	other := pod("vpn", "other-ccc-1", map[string]string{"pod-template-hash": "ccc"}, controller("ReplicaSet", "other-ccc"))
	bare1, bare2 := pod("vpn", "b1", nil, nil), pod("vpn", "b2", nil, nil)
	if !SameWorkload(old, nw) || SameWorkload(old, other) || SameWorkload(bare1, bare2) || SameWorkload(old, bare1) {
		t.Error("SameWorkload disagrees")
	}
	nsOther := pod("media", "app-aaa-1", map[string]string{"pod-template-hash": "aaa"}, controller("ReplicaSet", "app-aaa"))
	if SameWorkload(old, nsOther) {
		t.Error("same name in another namespace is the same workload")
	}
}

func TestPeerEntryMatches(t *testing.T) {
	dep := pod("vpn", "sonarr-7d9f-xk2", map[string]string{"pod-template-hash": "7d9f"}, controller("ReplicaSet", "sonarr-7d9f"))
	sts := pod("vpn", "radarr-0", nil, controller("StatefulSet", "radarr"))
	bare := pod("vpn", "bare", nil, nil)
	tests := []struct {
		e    PeerEntry
		p    *corev1.Pod
		want bool
	}{
		{PeerEntry{"vpn", "sonarr"}, dep, true},
		{PeerEntry{"vpn", "sonarr-7d9f-xk2"}, dep, true},
		{PeerEntry{"vpn", "radarr"}, sts, true},
		{PeerEntry{"vpn", "radarr-0"}, sts, true},
		{PeerEntry{"vpn", "bare"}, bare, true},
		{PeerEntry{"media", "sonarr"}, dep, false},
		{PeerEntry{"vpn", "radarr"}, dep, false},
		{PeerEntry{"vpn", "sonarr-7d9f"}, dep, false}, // the ReplicaSet name is not a workload name
		{PeerEntry{"vpn", "other"}, bare, false},
	}
	for _, tt := range tests {
		if got := tt.e.Matches(tt.p); got != tt.want {
			t.Errorf("%s matches %s = %v, want %v", tt.e, tt.p.Name, got, tt.want)
		}
	}
}

func TestHash(t *testing.T) {
	base := map[string]string{KeyIPv4: "198.19.0.5", KeyPeers: "x", "other/key": "1"}
	h := Hash(base)
	if len(h) != hashLength {
		t.Fatalf("hash %q", h)
	}
	same := map[string]string{KeyPeers: "x", KeyIPv4: "198.19.0.5", KeyInjected: "abcd", KeyAdmitted: "ffff", "other/key": "2"}
	if Hash(same) != h {
		t.Error("the stamps and foreign keys must not change the hash")
	}
	for name, m := range map[string]map[string]string{
		"changed value": {KeyIPv4: "198.19.0.6", KeyPeers: "x"},
		"added key":     {KeyIPv4: "198.19.0.5", KeyPeers: "x", KeyIPv6: "fd00::1"},
		"removed key":   {KeyIPv4: "198.19.0.5"},
	} {
		if Hash(m) == h {
			t.Errorf("%s: the hash did not change", name)
		}
	}
	if Hash(nil) != Hash(map[string]string{}) {
		t.Error("nil and empty differ")
	}
}
