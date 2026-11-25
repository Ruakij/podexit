// SPDX-License-Identifier: GPL-3.0-only

package nft

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/tunnel"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func golden(t *testing.T, name string, rs Ruleset) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden")
	got := rs.String()
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if got != string(want) {
		t.Errorf("%s differs from the golden file, run with -update to accept\n--- got\n%s", name, got)
	}
}

var (
	a  = netip.MustParseAddr
	pf = netip.MustParsePrefix
)

// gatewaySpec is a vpn mode gateway with the fou driver and two peers, dual stack.
func gatewaySpec() GatewaySpec {
	return GatewaySpec{
		Exit:          config.ExitVPN,
		ExitInterface: "tun0",
		VPNEndpoints:  []netip.Addr{a("203.0.113.7"), a("2001:db8::7")},
		VPNPorts:      []uint16{51820, 1194},
		LocalCIDRs: []netip.Prefix{
			pf("10.0.0.0/8"), pf("10.42.0.0/16"), pf("100.64.0.0/10"), pf("172.16.0.0/12"), pf("fd00::/8"),
		},
		Driver:      tunnel.FOU,
		OuterFamily: addr.IPv4,
		TunnelPorts: []tunnel.Port{
			{Family: addr.IPv4, Proto: "udp", Number: 5555},
			{Family: addr.IPv6, Proto: "udp", Number: 5556},
		},
		TunnelPrefixes: []netip.Prefix{pf("198.18.0.0/15"), pf("fd00:172:16::/64")},
		GatewayAddrs:   []netip.Addr{a("198.19.0.1"), a("fd00:172:16::1")},
		ControlPort:    4790,
		HealthPort:     8080,
		DNSPort:        5353,
		PodIPs:         []netip.Addr{a("10.42.0.5"), a("10.42.1.9"), a("10.42.2.3")},
		Peers: []Peer{
			{PodIP: a("10.42.0.5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5"), Device4: "pxa4", Device6: "pxa6"},
			{PodIP: a("10.42.1.9"), IPv4: a("198.18.1.9"), Device4: "pxb4"},
		},
		IPv6Available: true,
		NAT:           config.NATMasquerade,
		MSSClamp:      true,
	}
}

// peerTrafficSample has one group per scope and two explicit pairs.
func peerTrafficSample() PeerTraffic {
	return PeerTraffic{
		Groups: []PeerGroup{
			{Scope: annot.ScopeCluster, Name: "", Members: []netip.Addr{a("198.18.0.5"), a("198.18.1.9"), a("fd00:172:16::1234:5")},
				Receivers: []netip.Addr{a("198.18.1.9")}},
			{Scope: annot.ScopeWorkload, Name: "vpn/StatefulSet/sonarr", Members: []netip.Addr{a("198.18.0.5"), a("fd00:172:16::1234:5")},
				Receivers: []netip.Addr{a("198.18.0.5"), a("fd00:172:16::1234:5")}},
			{Scope: annot.ScopeNamespace, Name: "vpn", Members: []netip.Addr{a("198.18.0.5"), a("198.18.1.9")},
				Receivers: []netip.Addr{a("198.18.0.5")}},
		},
		Pairs: []PeerPair{
			{From: a("198.18.1.9"), To: a("198.18.0.5")},
			{From: a("fd00:172:16::1234:5"), To: a("fd00:172:16::1234:9")},
		},
	}
}

func TestRenderGateway(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*GatewaySpec)
	}{
		{"vpn-fou", func(*GatewaySpec) {}},
		{"vpn-fou-no-peers", func(s *GatewaySpec) { s.Peers, s.PodIPs = nil, nil }},
		{"vpn-gue-outer-ipv6", func(s *GatewaySpec) {
			s.Driver, s.OuterFamily = tunnel.GUE, addr.IPv6
			s.TunnelPorts = []tunnel.Port{{Proto: "udp", Number: 5557}}
			s.PodIPs = []netip.Addr{a("fd00:42::5"), a("fd00:42::9")}
			s.Peers = []Peer{
				{PodIP: a("fd00:42::5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5"), Device4: "pxa", Device6: "pxa"},
				{PodIP: a("fd00:42::9"), IPv6: a("fd00:172:16::1234:9"), Device6: "pxb"},
			}
		}},
		{"vpn-ipip", func(s *GatewaySpec) {
			s.Driver, s.TunnelPorts = tunnel.IPIP, nil
			s.Peers = []Peer{{PodIP: a("10.42.0.5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5"), Device4: "pxa", Device6: "pxa"}}
		}},
		{"vpn-vxlan", func(s *GatewaySpec) {
			s.Driver, s.VXLANDevice = tunnel.VXLAN, "podexit0"
			s.TunnelPorts = []tunnel.Port{{Proto: "udp", Number: 4789}}
			s.Peers = []Peer{
				{PodIP: a("10.42.0.5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5")},
				{PodIP: a("10.42.1.9"), IPv4: a("198.18.1.9")},
			}
		}},
		{"vpn-ipv6-unavailable", func(s *GatewaySpec) { s.IPv6Available = false }},
		{"vpn-no-endpoints", func(s *GatewaySpec) { s.VPNEndpoints, s.VPNPorts = nil, nil }},
		{"vpn-forwards", func(s *GatewaySpec) {
			s.Forwards = []Forward{
				{Proto: "tcp", Port: 6517, Family: addr.IPv4, Target: a("198.18.0.5")},
				{Proto: "tcp", Port: 6517, Family: addr.IPv6, Target: a("fd00:172:16::1234:5")},
				{Proto: "udp", Port: 6517, Family: addr.IPv4, Target: a("198.18.0.5")},
			}
		}},
		{"vpn-snat", func(s *GatewaySpec) {
			s.NAT, s.SNATIPv4, s.SNATIPv6 = config.NATSNAT, a("192.0.2.10"), a("2001:db8::10")
			s.MSSClamp = false
		}},
		{"vpn-nat-none", func(s *GatewaySpec) { s.NAT = config.NATNone }},
		{"direct", func(s *GatewaySpec) {
			s.Exit, s.ExitInterface, s.VPNEndpoints, s.VPNPorts = config.ExitDirect, "", nil, nil
		}},
		{"peer-traffic", func(s *GatewaySpec) {
			s.PeerTraffic = peerTrafficSample()
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := gatewaySpec()
			c.mod(&s)
			rs, err := RenderGateway(s)
			if err != nil {
				t.Fatal(err)
			}
			golden(t, "gateway-"+c.name, rs)
		})
	}
}

func TestRenderGatewayIsStable(t *testing.T) {
	s := gatewaySpec()
	s.PeerTraffic = PeerTraffic{Groups: []PeerGroup{
		{Scope: annot.ScopeNamespace, Name: "b", Members: []netip.Addr{a("198.18.0.5")}, Receivers: []netip.Addr{a("198.18.0.5")}},
		{Scope: annot.ScopeNamespace, Name: "a", Members: []netip.Addr{a("198.18.1.9")}, Receivers: []netip.Addr{a("198.18.1.9")}},
	}}
	want, err := RenderGateway(s)
	if err != nil {
		t.Fatal(err)
	}
	// Reordering the lists must not change the output.
	s.Peers[0], s.Peers[1] = s.Peers[1], s.Peers[0]
	s.PodIPs[0], s.PodIPs[2] = s.PodIPs[2], s.PodIPs[0]
	s.LocalCIDRs[0], s.LocalCIDRs[4] = s.LocalCIDRs[4], s.LocalCIDRs[0]
	s.PeerTraffic.Groups[0], s.PeerTraffic.Groups[1] = s.PeerTraffic.Groups[1], s.PeerTraffic.Groups[0]
	got, err := RenderGateway(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != want.String() {
		t.Errorf("output depends on the order of the spec lists\n--- got\n%s\n--- want\n%s", got, want)
	}
}

func TestRenderGatewayErrors(t *testing.T) {
	cases := map[string]func(*GatewaySpec){
		"unknown exit":             func(s *GatewaySpec) { s.Exit = "x" },
		"vpn without interface":    func(s *GatewaySpec) { s.ExitInterface = "" },
		"direct with endpoints":    func(s *GatewaySpec) { s.Exit, s.ExitInterface = config.ExitDirect, "" },
		"unknown driver":           func(s *GatewaySpec) { s.Driver = "x" },
		"no outer family":          func(s *GatewaySpec) { s.OuterFamily = 0 },
		"fou without ports":        func(s *GatewaySpec) { s.TunnelPorts = nil },
		"vxlan without device":     func(s *GatewaySpec) { s.Driver = tunnel.VXLAN },
		"no control port":          func(s *GatewaySpec) { s.ControlPort = 0 },
		"snat without address":     func(s *GatewaySpec) { s.NAT = config.NATSNAT },
		"peer of the wrong family": func(s *GatewaySpec) { s.Peers[0].PodIP = a("fd00::5") },
		"peer without device":      func(s *GatewaySpec) { s.Peers[0].Device4 = "" },
		"forward of the wrong family": func(s *GatewaySpec) {
			s.Forwards = []Forward{{Proto: "tcp", Port: 1, Family: addr.IPv6, Target: a("198.18.0.5")}}
		},
		"invalid peer scope": func(s *GatewaySpec) {
			s.PeerTraffic.Groups = []PeerGroup{{Scope: "none", Name: "x"}}
		},
		"too many peer groups": func(s *GatewaySpec) {
			for i := range maxPeerGroups + 1 {
				s.PeerTraffic.Groups = append(s.PeerTraffic.Groups, PeerGroup{Scope: annot.ScopeNamespace, Name: strconv.Itoa(i)})
			}
		},
		"conflicting map entries": func(s *GatewaySpec) {
			s.PeerTraffic.Groups = []PeerGroup{
				{Scope: annot.ScopeNamespace, Name: "a", Members: []netip.Addr{a("198.18.0.5")}},
				{Scope: annot.ScopeNamespace, Name: "b", Members: []netip.Addr{a("198.18.0.5")}},
			}
		},
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			s := gatewaySpec()
			mod(&s)
			if _, err := RenderGateway(s); err == nil {
				t.Error("want an error")
			}
		})
	}
}

func clientSpec() ClientSpec {
	return ClientSpec{
		GatewayIPs:    []netip.Addr{a("10.42.3.7"), a("fd00:42::7")},
		ControlPort:   4790,
		TunnelPorts:   []uint16{5555, 5556},
		ClusterCIDRs:  []netip.Prefix{pf("10.42.0.0/16"), pf("10.43.0.0/16"), pf("fd00:42::/48"), pf("fd00:43::/108")},
		TunnelDevices: []string{"podexit4", "podexit6"},
	}
}

func TestRenderClient(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*ClientSpec)
	}{
		{"fou", func(*ClientSpec) {}},
		{"before-tunnel", func(s *ClientSpec) { s.TunnelDevices = nil }},
		{"ipip", func(s *ClientSpec) { s.TunnelPorts, s.TunnelProtocols = nil, []uint8{4, 41} }},
		{"ipv4-only", func(s *ClientSpec) {
			s.GatewayIPs = s.GatewayIPs[:1]
			s.ClusterCIDRs = s.ClusterCIDRs[:2]
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := clientSpec()
			c.mod(&s)
			rs, err := RenderClient(s)
			if err != nil {
				t.Fatal(err)
			}
			golden(t, "client-"+c.name, rs)
		})
	}
}

func TestRenderClientErrors(t *testing.T) {
	cases := map[string]func(*ClientSpec){
		"no control port": func(s *ClientSpec) { s.ControlPort = 0 },
		"bad device":      func(s *ClientSpec) { s.TunnelDevices = []string{"a/b"} },
		"empty device":    func(s *ClientSpec) { s.TunnelDevices = []string{"podexit4", ""} },
		"bad gateway":     func(s *ClientSpec) { s.GatewayIPs = []netip.Addr{{}} },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			s := clientSpec()
			mod(&s)
			if _, err := RenderClient(s); err == nil {
				t.Error("want an error")
			}
		})
	}
}

func TestIntervalSet(t *testing.T) {
	got := intervalSet("x", TypeIPv4, []netip.Prefix{
		pf("10.0.0.0/9"), pf("10.128.0.0/9"), pf("10.1.0.0/16"), pf("192.168.1.0/24"), pf("192.168.3.0/24"), pf("192.168.2.0/24"),
	})
	var texts []string
	for _, e := range got.Elements {
		texts = append(texts, e.Key[0])
	}
	if want := "10.0.0.0/8 192.168.1.0-192.168.3.255"; strings.Join(texts, " ") != want {
		t.Errorf("got %v, want %s", texts, want)
	}
}
