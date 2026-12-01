// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"flag"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
)

// prodArgs are the prod values of the design for the vpn namespace.
var prodArgs = []string{
	"-gateway-service=podexit-gateway.vpn.svc.cluster.local",
	"-image=ghcr.io/ruakij/podexit:1.0.0",
	"-routed-namespaces=vpn",
	"-pod-cidr-ipv4=10.42.0.0/16",
	"-tunnel-ipv4=198.18.0.0/15",
	"-tunnel-ipv6=fd00:172:16::/64",
	"-vpn-interface=wg0",
	"-tunnel-mtu=1320",
	"-tunnel-timeout=45s",
	"-local-cidrs=10.0.0.0/8,192.168.0.0/16,100.64.0.0/10,fd42::/55,fd43::/108",
	"-dns-kubernetes=10.43.0.10,fd43::a",
	"-vpn-endpoints=213.152.161.151",
	"-vpn-ports=1637",
	"-forward-allow=vpn/qbittorrent=tcp/6517+udp/6517",
	"-pod-cidr-ipv6=fd42::/56",
	"-service-cidr=10.43.0.0/16,fd43::/112",
}

func parseGateway(t *testing.T, args ...string) Gateway {
	t.Helper()
	var g Gateway
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	g.Register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("parse %v: %v", args, err)
	}
	return g
}

func withArgs(extra ...string) []string { return append(append([]string(nil), prodArgs...), extra...) }

func TestGatewayProd(t *testing.T) {
	r, err := parseGateway(t, prodArgs...).Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if r.Exit != ExitVPN || r.VPNInterface != "wg0" || r.Flags.TunnelMTU != 1320 || r.Flags.TunnelTimeout != 45*time.Second {
		t.Errorf("exit settings: %+v", r)
	}
	if !r.Addr.Has(addr.IPv4) || !r.Addr.Has(addr.IPv6) || r.Addr.Gateway(addr.IPv4) != netip.MustParseAddr("198.19.0.1") {
		t.Errorf("addressing: %+v", r.Addr)
	}
	if r.Tunnel.OuterFamily != addr.IPv4 || r.Tunnel.FOUPortIPv4 != 5555 || r.Tunnel.FOUPortIPv6 != 5556 || len(r.Tunnel.Families) != 2 {
		t.Errorf("tunnel: %+v", r.Tunnel)
	}
	if len(r.LocalCIDRs) != 5 || len(r.DNSKubernetes) != 2 || len(r.Namespaces) != 1 {
		t.Errorf("lists: %+v", r)
	}
	if r.DNSUpstream != netip.MustParseAddrPort("127.0.0.1:53") || r.PeerTraffic != annot.ScopeNone || r.NAT.Mode != NATMasquerade {
		t.Errorf("defaults: %v %v %v", r.DNSUpstream, r.PeerTraffic, r.NAT)
	}
	if !reflect.DeepEqual(r.VPNEndpoints, []netip.Addr{netip.MustParseAddr("213.152.161.151")}) || !reflect.DeepEqual(r.VPNPorts, []uint16{1637}) {
		t.Errorf("vpn egress: %v %v", r.VPNEndpoints, r.VPNPorts)
	}
	wantRev := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("fd42::/56"), netip.MustParsePrefix("10.43.0.0/16"), netip.MustParsePrefix("fd43::/112")}
	if !reflect.DeepEqual(r.KubernetesReverse, wantRev) || r.HealthPort != 8081 {
		t.Errorf("kubernetes reverse %v, health port %d", r.KubernetesReverse, r.HealthPort)
	}
	want := []ForwardAllowEntry{{"vpn", "qbittorrent", []annot.Port{{Proto: annot.TCP, Number: 6517}, {Proto: annot.UDP, Number: 6517}}}}
	if !reflect.DeepEqual(r.ForwardAllow, want) {
		t.Errorf("forward-allow: %+v", r.ForwardAllow)
	}
}

func TestGatewayDefaults(t *testing.T) {
	g := parseGateway(t)
	if g.Exit != "vpn" || g.TunnelDriver != "fou" || g.TunnelOuterFamily != "ipv4" || g.TunnelIPv4 != "198.18.0.0/15" ||
		g.TunnelIPv6 != "fdd1:f776:87a9::/64" || g.FOUPortIPv4 != 5555 || g.FOUPortIPv6 != 5556 || g.GUEPort != 5557 ||
		g.VXLANID != 42 || g.VXLANPort != 4789 || g.PeerTraffic != "none" || g.NAT != "masquerade" ||
		g.DNSZone != "podexit.internal" ||
		g.DNSLocalDomains.String() != "cluster.local" || g.TunnelMTU != 0 || g.TunnelTimeout != 30*time.Second {
		t.Errorf("defaults: %+v", g)
	}
	// Only the required settings are missing.
	err := g.Validate()
	for _, want := range []string{"-gateway-service is required", "-image is required", "-routed-namespaces is required", "-pod-cidr-ipv4 is required"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("defaults error = %v, want it to contain %q", err, want)
		}
	}
}

// TestGatewayErrors has one case per structural error. Each case starts from the
// prod arguments, and the later flag wins.
func TestGatewayErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		// enums
		{"exit", []string{"-exit=both"}, `-exit "both"`},
		{"driver", []string{"-tunnel-driver=geneve"}, `-tunnel-driver "geneve"`},
		{"outer family", []string{"-tunnel-outer-family=v6"}, "-tunnel-outer-family"},
		{"peer traffic", []string{"-peer-traffic=all"}, "-peer-traffic: invalid peer scope"},
		{"nat", []string{"-nat=pat"}, `-nat "pat"`},
		// required
		{"gateway service missing", []string{"-gateway-service="}, "-gateway-service is required"},
		{"image missing", []string{"-image="}, "-image is required"},
		{"gateway service invalid", []string{"-gateway-service=Not_A_Name"}, "not a DNS name"},
		{"namespaces missing", []string{"-routed-namespaces="}, "-routed-namespaces is required"},
		{"namespace invalid", []string{"-routed-namespaces=vpn,Bad_NS"}, "not a namespace name"},
		{"namespace twice", []string{"-routed-namespaces=vpn,vpn"}, "twice"},
		{"api server cidrs syntax", []string{"-api-server-cidrs=10.43.0.1"}, "-api-server-cidrs: invalid prefix"},
		{"dns kubernetes missing", []string{"-dns-kubernetes="}, "-dns-kubernetes is required while"},
		// prefix syntax
		{"tunnel v4 syntax", []string{"-tunnel-ipv4=198.18.0.0"}, `-tunnel-ipv4: invalid prefix "198.18.0.0"`},
		{"tunnel v6 syntax", []string{"-tunnel-ipv6=fd00::/x"}, "-tunnel-ipv6: invalid prefix"},
		{"tunnel v4 host bits", []string{"-tunnel-ipv4=198.19.0.0/15"}, "host bits set"},
		{"tunnel v4 is v6", []string{"-tunnel-ipv4=fd00::/15"}, "wrong family"},
		{"tunnel v6 is v4", []string{"-tunnel-ipv6=198.18.0.0/15"}, "wrong family"},
		{"pod cidr syntax", []string{"-pod-cidr-ipv4=10.42.0.0"}, "-pod-cidr-ipv4: invalid prefix"},
		{"pod cidr missing", []string{"-pod-cidr-ipv4="}, "-pod-cidr-ipv4 is required"},
		{"ipv4 off, outer ipv4 needs the pod cidr", []string{"-tunnel-ipv4=", "-pod-cidr-ipv4="}, "-pod-cidr-ipv4 is required while -tunnel-outer-family is ipv4"},
		{"outer ipv6 needs the pod cidr", []string{"-tunnel-outer-family=ipv6", "-tunnel-ipv4=", "-pod-cidr-ipv4=", "-pod-cidr-ipv6="}, "-pod-cidr-ipv6 is required while -tunnel-outer-family is ipv6"},
		{"ipv4 off, pod cidr v4 family", []string{"-tunnel-ipv4=", "-pod-cidr-ipv4=fd42::/56"}, "not an IPv4 prefix"},
		{"pod cidr v6", []string{"-pod-cidr-ipv4=fd42::/56"}, "not an IPv4 prefix"},
		{"local cidr syntax", []string{"-local-cidrs=10.0.0.0/8,nope"}, `-local-cidrs: invalid prefix "nope"`},
		{"local cidr host bits", []string{"-local-cidrs=10.0.0.1/8"}, "host bits set"},
		// shape of the tunnel prefixes
		{"tunnel v4 not one bit shorter", []string{"-tunnel-ipv4=198.16.0.0/14"}, "one bit shorter"},
		{"tunnel v4 same as pod", []string{"-tunnel-ipv4=198.18.0.0/16"}, "one bit shorter"},
		{"tunnel v6 not 64", []string{"-tunnel-ipv6=fd00:172:16::/48"}, "must be a /64"},
		{"tunnel v6 is 65", []string{"-tunnel-ipv6=fd00:172:16::/65"}, "must be a /64"},
		{"both families off", []string{"-tunnel-ipv4=", "-tunnel-ipv6="}, "both tunnel families are off"},
		// overlaps
		{"tunnel v4 overlaps pod cidr", []string{"-pod-cidr-ipv4=198.18.0.0/16", "-local-cidrs=10.0.0.0/8"}, "overlaps -pod-cidr-ipv4"},
		{"tunnel v4 overlaps local cidr", []string{"-local-cidrs=10.0.0.0/8,198.18.4.0/24"}, "overlaps -local-cidrs entry 198.18.4.0/24"},
		{"tunnel v4 inside local cidr", []string{"-local-cidrs=198.0.0.0/8"}, "overlaps -local-cidrs entry 198.0.0.0/8"},
		{"tunnel v6 overlaps local cidr", []string{"-local-cidrs=fd00::/8"}, "-tunnel-ipv6 fd00:172:16::/64 overlaps -local-cidrs entry fd00::/8"},
		{"tunnel v6 equals local cidr", []string{"-local-cidrs=fd00:172:16::/64"}, "overlaps -local-cidrs"},
		// drivers
		{"fou outer v6 both families", []string{"-tunnel-outer-family=ipv6"}, "use gue"},
		{"fou ports equal", []string{"-fou-port-ipv6=5555"}, "used twice"},
		{"gue port zero", []string{"-gue-port=0"}, "-gue-port 0: port must be 1 to 65535"},
		{"fou port too big", []string{"-fou-port-ipv4=65536"}, "-fou-port-ipv4 65536"},
		{"vxlan port negative", []string{"-vxlan-port=-1"}, "-vxlan-port -1"},
		{"vxlan id too big", []string{"-vxlan-id=16777216"}, "-vxlan-id 16777216"},
		// mtu
		{"vpn mtu below 1280 with ipv6", []string{"-tunnel-mtu=1200"}, "-tunnel-mtu 1200 is below 1280"},
		{"vpn mtu negative", []string{"-tunnel-mtu=-5"}, "-tunnel-mtu -5"},
		{"vpn mtu absurd", []string{"-tunnel-mtu=70000"}, "-tunnel-mtu 70000"},
		{"vpn mtu tiny without ipv6", []string{"-tunnel-ipv6=", "-tunnel-mtu=100"}, "-tunnel-mtu 100"},
		// timeout
		{"timeout below two poll intervals", []string{"-tunnel-timeout=19s"}, "-tunnel-timeout 19s: want at least 20s"},
		{"timeout negative", []string{"-tunnel-timeout=-1s"}, "-tunnel-timeout -1s"},
		// exit
		{"vpn interface too long", []string{"-vpn-interface=averyveryverylongname"}, "not a valid interface name"},
		{"vpn endpoint syntax", []string{"-vpn-endpoints=vpn.example.com"}, "invalid IP address"},
		{"vpn port syntax", []string{"-vpn-ports=0"}, "invalid port"},
		{"vpn port not a number", []string{"-vpn-ports=wg"}, "invalid port"},
		{"endpoints without ports", []string{"-vpn-ports="}, "must be set together"},
		{"ports without endpoints", []string{"-vpn-endpoints="}, "must be set together"},
		// direct mode
		{"direct with vpn interface", []string{"-exit=direct", "-dns-upstream=10.43.0.10", "-vpn-interface=wg0", "-vpn-endpoints=", "-vpn-ports="}, "-vpn-interface is set but -exit is direct"},
		{"direct with vpn endpoints", []string{"-exit=direct", "-dns-upstream=10.43.0.10", "-vpn-interface=", "-vpn-ports="}, "-vpn-endpoints is set but -exit is direct"},
		{"direct with vpn ports", []string{"-exit=direct", "-dns-upstream=10.43.0.10", "-vpn-interface=", "-vpn-endpoints="}, "-vpn-ports is set but -exit is direct"},
		{"direct without dns upstream or kubernetes dns", []string{"-exit=direct", "-dns-kubernetes=", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports="}, "-dns-upstream is required with -exit direct"},
		// dns
		{"dns upstream is a name", []string{"-dns-upstream=dns.example.com:53"}, "must be an IP address"},
		{"dns upstream syntax", []string{"-dns-upstream=::::"}, "-dns-upstream"},
		{"dns upstream port zero", []string{"-dns-upstream=1.1.1.1:0"}, "-dns-upstream"},
		{"dns upstream in local cidrs in vpn mode", []string{"-dns-upstream=10.43.0.10"}, "inside -local-cidrs entry 10.0.0.0/8"},
		{"dns upstream v6 in local cidrs", []string{"-dns-upstream=[fd43::a]:53"}, "inside -local-cidrs entry fd43::/108"},
		{"dns local domain", []string{"-dns-local-domains=cluster.local,Bad Domain"}, "not a domain"},
		{"dns zone", []string{"-dns-zone=bad_zone"}, "-dns-zone"},
		{"dns kubernetes syntax", []string{"-dns-kubernetes=10.43.0.10,kube-dns"}, `invalid IP address "kube-dns"`},
		// nat
		{"snat without v6", []string{"-nat=snat:1.2.3.4"}, "snat needs an ipv6 address"},
		{"snat without v4", []string{"-nat=snat:,fd00::1"}, "snat needs an ipv4 address"},
		{"snat wrong family", []string{"-nat=snat:fd00::1,fd00::2"}, `"fd00::1" is not an ipv4 address`},
		{"snat syntax", []string{"-nat=snat:x,y"}, "is not an ipv4 address"},
		// forward-allow
		{"forward-allow no equals", []string{"-forward-allow=vpn/qbittorrent"}, "want <namespace>/<serviceaccount>=<ports>"},
		{"forward-allow no slash", []string{"-forward-allow=qbittorrent=tcp/80"}, "want <namespace>/<serviceaccount>=<ports>"},
		{"forward-allow bad namespace", []string{"-forward-allow=VPN/qbittorrent=tcp/80"}, "invalid namespace"},
		{"forward-allow bad account", []string{"-forward-allow=vpn/Qbit_torrent=tcp/80"}, "invalid ServiceAccount"},
		{"forward-allow bad protocol", []string{"-forward-allow=vpn/qbittorrent=sctp/80"}, "tcp or udp"},
		{"forward-allow port zero", []string{"-forward-allow=vpn/qbittorrent=tcp/0"}, "1 to 65535"},
		{"forward-allow port too big", []string{"-forward-allow=vpn/qbittorrent=tcp/65536"}, "1 to 65535"},
		{"forward-allow bad family", []string{"-forward-allow=vpn/qbittorrent=tcp/80@5"}, "@4 or @6"},
		{"forward-allow no ports", []string{"-forward-allow=vpn/qbittorrent="}, "no ports"},
		{"forward-allow comma instead of plus", []string{"-forward-allow=vpn/qbittorrent=tcp/80,udp/80"}, "-forward-allow"},
		{"forward-allow not routed", []string{"-forward-allow=media/plex=tcp/80"}, "namespace media is not in -routed-namespaces"},
		{"forward-allow twice", []string{"-forward-allow=vpn/qbittorrent=tcp/80"}, "twice"},
		{"pod cidr v6 is v4", []string{"-pod-cidr-ipv6=10.1.0.0/16"}, "not an IPv6 prefix"},
		{"pod cidr v6 syntax", []string{"-pod-cidr-ipv6=fd42::"}, "-pod-cidr-ipv6: invalid prefix"},
		{"service cidr syntax", []string{"-service-cidr=10.43.0.1/16"}, "-service-cidr: prefix"},
		{"health listen", []string{"-health-listen=8081"}, "-health-listen"},
		{"health listen port", []string{"-health-listen=:0"}, "-health-listen"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := parseGateway(t, withArgs(tt.args...)...).Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestGatewayValid(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"gue outer v6 both families", []string{"-tunnel-driver=gue", "-tunnel-outer-family=ipv6"}},
		{"fou outer v6 ipv6 only", []string{"-tunnel-outer-family=ipv6", "-tunnel-ipv4="}},
		{"fou outer v6 ipv4 only", []string{"-tunnel-outer-family=ipv6", "-tunnel-ipv6="}},
		{"ipip outer v6", []string{"-tunnel-driver=ipip", "-tunnel-outer-family=ipv6"}},
		{"vxlan", []string{"-tunnel-driver=vxlan"}},
		{"ipv6 off, small mtu", []string{"-tunnel-ipv6=", "-tunnel-mtu=1000"}},
		{"ipv4 off, the outer ipv4 still needs the pod cidr", []string{"-tunnel-ipv4="}},
		{"ipv6 outer with its pod cidr", []string{"-tunnel-outer-family=ipv6", "-pod-cidr-ipv4=", "-tunnel-ipv4="}},
		{"mtu from the exit interface", []string{"-tunnel-mtu=0"}},
		{"no vpn egress allowed", []string{"-vpn-endpoints=", "-vpn-ports="}},
		{"two forward-allow entries", []string{"-forward-allow=vpn/sonarr=tcp/8989@6+udp/53@4"}},
		{"explicit upstream outside local cidrs", []string{"-dns-upstream=1.1.1.1"}},
		{"upstream v6 with port", []string{"-dns-upstream=[2606:4700:4700::1111]:853"}},
		{"upstream loopback inside local cidrs", []string{"-local-cidrs=10.0.0.0/8,127.0.0.0/8,fd43::/108", "-dns-upstream=127.0.0.1:5353"}},
		{"snat", []string{"-nat=snat:203.0.113.5,2001:db8::5"}},
		{"snat v4 only", []string{"-tunnel-ipv6=", "-nat=snat:203.0.113.5"}},
		{"nat none", []string{"-nat=none"}},
		{"peer traffic cluster", []string{"-peer-traffic=cluster"}},
		{"empty forward-allow", []string{"-forward-allow="}},
		{"dns kubernetes outside local cidrs in direct mode", []string{"-exit=direct", "-dns-kubernetes=169.254.20.10", "-dns-upstream=1.1.1.1", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports="}},
		{"node local dns in local cidrs in vpn mode", []string{"-dns-kubernetes=169.254.20.10", "-local-cidrs=10.0.0.0/8,169.254.20.10/32,fd42::/55,fd43::/108,100.64.0.0/10"}},
		{"direct mode", []string{"-exit=direct", "-dns-upstream=1.1.1.1", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports="}},
		{"dns upstream inside local cidrs in direct mode", []string{"-exit=direct", "-dns-upstream=10.43.0.10", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports="}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := parseGateway(t, withArgs(tt.args...)...).Validate(); err != nil {
				t.Errorf("Validate() = %v", err)
			}
		})
	}
}

func TestGatewayDirectResolved(t *testing.T) {
	g := parseGateway(t, withArgs("-exit=direct", "-dns-upstream=10.43.0.10", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports=")...)
	r, err := g.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if r.VPNInterface != "" || r.DNSUpstream != netip.MustParseAddrPort("10.43.0.10:53") {
		t.Errorf("got %q %v", r.VPNInterface, r.DNSUpstream)
	}
}

func TestGatewayReportsEveryError(t *testing.T) {
	err := parseGateway(t, "-exit=x", "-tunnel-driver=y", "-peer-traffic=z", "-nat=w").Validate()
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"-exit", "-tunnel-driver", "-peer-traffic", "-nat", "-gateway-service is required"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestVPNInterfaceDefault(t *testing.T) {
	r, err := parseGateway(t, withArgs("-vpn-interface=")...).Resolve()
	if err != nil || r.VPNInterface != "tun0" {
		t.Errorf("got %v, %v", r, err)
	}
}

func TestForwardAllowRepeatAndEnvSeed(t *testing.T) {
	g := parseGateway(t, withArgs("-forward-allow=vpn/sonarr=tcp/8989", "-forward-allow=vpn/radarr=tcp/7878,vpn/lidarr=tcp/8686")...)
	r, err := g.Resolve()
	if err != nil || len(r.ForwardAllow) != 4 {
		t.Fatalf("got %+v, %v", r, err)
	}

	// A value seeded from the environment is replaced by the first flag.
	var g2 Gateway
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	g2.Register(fs)
	f := fs.Lookup("forward-allow")
	if err := f.Value.Set("vpn/a=tcp/1,vpn/b=tcp/2"); err != nil {
		t.Fatal(err)
	}
	f.Value.(interface{ MarkDefault() }).MarkDefault()
	if err := fs.Parse([]string{"-forward-allow=vpn/c=tcp/3"}); err != nil {
		t.Fatal(err)
	}
	if got := g2.ForwardAllow.Items; !reflect.DeepEqual(got, []string{"vpn/c=tcp/3"}) {
		t.Errorf("flag did not replace the env value: %v", got)
	}
}

func TestParseForwardAllow(t *testing.T) {
	e, err := ParseForwardAllow("vpn/qbittorrent=tcp/6517+udp/6517+tcp/8080@6")
	want := ForwardAllowEntry{"vpn", "qbittorrent", []annot.Port{
		{Proto: annot.TCP, Number: 6517}, {Proto: annot.UDP, Number: 6517}, {Proto: annot.TCP, Number: 8080, Family: addr.IPv6},
	}}
	if err != nil || !reflect.DeepEqual(e, want) {
		t.Errorf("got %+v, %v", e, err)
	}
}

func TestList(t *testing.T) {
	var l List
	_ = l.Set(" a, b ,,c ")
	if !reflect.DeepEqual([]string(l), []string{"a", "b", "c"}) || l.String() != "a,b,c" {
		t.Errorf("got %v", l)
	}
	_ = l.Set("")
	if len(l) != 0 {
		t.Errorf("empty value left %v", l)
	}
}

func parseClient(t *testing.T, args ...string) Client {
	t.Helper()
	var c Client
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c.Register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClient(t *testing.T) {
	valid := []string{"-gateway-ips=10.43.0.5,fd43::5", "-wire-digest=0123456789abcdef", "-local-cidrs=10.0.0.0/8,fd42::/55", "-pod-cidr-ipv4=10.42.0.0/16"}
	extra := func(a ...string) []string { return append(append([]string(nil), valid...), a...) }
	r, err := parseClient(t, valid...).Resolve()
	if err != nil || len(r.GatewayIPs) != 2 || len(r.LocalCIDRs) != 2 || len(r.Families) != 2 || len(r.Static) != 0 {
		t.Fatalf("got %+v, %v", r, err)
	}
	r, err = parseClient(t, extra("-families=ipv6", "-static-ipv4=198.18.0.77")...).Resolve()
	if err != nil || len(r.Families) != 1 || r.Families[0] != addr.IPv6 || r.Static[addr.IPv4] != netip.MustParseAddr("198.18.0.77") {
		t.Fatalf("got %+v, %v", r, err)
	}
	for name, tt := range map[string]struct {
		args []string
		want string
	}{
		"no gateway ips": {[]string{"-local-cidrs=10.0.0.0/8", "-pod-cidr-ipv4=10.42.0.0/16"}, "-gateway-ips is required"},
		"cidr syntax":    {extra("-local-cidrs=10.0.0.0"), "invalid prefix"},
		"ip is a name":   {extra("-gateway-ips=gateway"), "invalid IP address"},
		"family unknown": {extra("-families=ipv5"), "-families"},
		"family off":     {extra("-tunnel-ipv6=", "-families=ipv6"), "-families"},
		"static family":  {extra("-static-ipv4=fd00::1"), "is not an ipv4 address"},
		"driver":         {extra("-tunnel-driver=geneve"), "-tunnel-driver"},
	} {
		if err := parseClient(t, tt.args...).Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want it to contain %q", name, err, tt.want)
		}
	}
	// Empty local CIDRs are valid.
	r, err = parseClient(t, "-gateway-ips=10.43.0.5", "-wire-digest=0123456789abcdef", "-pod-cidr-ipv4=10.42.0.0/16").Resolve()
	if err != nil || len(r.LocalCIDRs) != 0 {
		t.Fatalf("empty local CIDRs: %+v, %v", r, err)
	}
	// The probe needs none of the other flags.
	if err := parseClient(t, "-probe").Validate(); err != nil {
		t.Errorf("probe: %v", err)
	}
}

func TestClientArgsRender(t *testing.T) {
	c := parseClient(t, "-gateway-ips=10.43.0.5", "-local-cidrs=10.0.0.0/8, fd42::/55", "-pod-cidr-ipv4=10.42.0.0/16", "-tunnel-mtu=1400")
	args := c.Args()
	for _, want := range []string{"-pod-cidr-ipv4=10.42.0.0/16", "-local-cidrs=10.0.0.0/8,fd42::/55", "-tunnel-driver=fou", "-tunnel-mtu=1400", "-tunnel-timeout=30s"} {
		if !slices.Contains(args, want) {
			t.Errorf("Args() = %v lacks %q", args, want)
		}
	}
	// The rendered arguments parse back into the same flags.
	back := parseClient(t, append(args, "-gateway-ips=10.43.0.5")...)
	if !reflect.DeepEqual(back.ClientArgs, c.ClientArgs) {
		t.Errorf("round trip: %+v != %+v", back.ClientArgs, c.ClientArgs)
	}
}

func parseController(t *testing.T, args ...string) Controller {
	t.Helper()
	var w Controller
	fs := flag.NewFlagSet("controller", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	w.Register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestController(t *testing.T) {
	valid := []string{
		"-gateway-service=gw.vpn.svc.cluster.local", "-local-cidrs=10.0.0.0/8,fd42::/55",
		"-routed-namespaces=vpn", "-pod-cidr-ipv4=10.42.0.0/16", "-image=ghcr.io/ruakij/podexit:1.0.0",
	}
	r, err := parseController(t, valid...).Resolve()
	if err != nil || !r.Addr.Has(addr.IPv4) || r.Flags.Listen != ":8443" || r.Flags.HealthListen != ":8081" || r.Flags.TLSDir != "/etc/podexit/tls" {
		t.Fatalf("got %+v, %v", r, err)
	}
	if !r.Flags.DenyPrivileged {
		t.Error("-deny-privileged is not on by default")
	}
	extra := func(a ...string) []string { return append(append([]string(nil), valid...), a...) }
	if r, err := parseController(t, extra("-deny-privileged=false")...).Resolve(); err != nil || r.Flags.DenyPrivileged {
		t.Errorf("-deny-privileged=false: %+v, %v", r, err)
	}
	cluster := extra("-pod-cidr-ipv6=fd42::/56", "-service-cidr=10.43.0.0/16,fd43::/112", "-dns-kubernetes=10.43.0.10", "-api-server-cidrs=192.168.1.10/32")
	if r, err := parseController(t, cluster...).Resolve(); err != nil || r.PodCIDRIPv6.String() != "fd42::/56" || len(r.ServiceCIDRs) != 2 ||
		len(r.DNSKubernetes) != 1 || len(r.APIServerCIDRs) != 1 {
		t.Errorf("cluster flags: %+v, %v", r, err)
	}
	for name, tt := range map[string]struct {
		args []string
		want string
	}{
		"pod cidr v6 family": {extra("-pod-cidr-ipv6=10.0.0.0/8"), "not an IPv6 prefix"},
		"pod cidr v6 syntax": {extra("-pod-cidr-ipv6=x"), "-pod-cidr-ipv6"},
		"service cidr":       {extra("-service-cidr=x"), "-service-cidr"},
		"dns":                {extra("-dns-kubernetes=x"), "-dns-kubernetes"},
		"api server cidrs":   {extra("-api-server-cidrs=x"), "-api-server-cidrs"},
		"no namespaces":      {extra("-routed-namespaces="), "-routed-namespaces is required"},
		"namespace invalid":  {extra("-routed-namespaces=A"), "not a namespace name"},
		"no image":           {extra("-image="), "-image is required"},
		"no tls dir":         {extra("-tls-dir="), "-tls-dir"},
		"bad listen":         {extra("-listen=9443"), "-listen"},
		"bad health listen":  {extra("-health-listen=8081"), "-health-listen"},
		"same listen":        {extra("-listen=:8081"), "must differ"},
		"listen port":        {extra("-listen=:0"), "-listen"},
		"tunnel shape":       {extra("-tunnel-ipv4=198.16.0.0/14"), "one bit shorter"},
		"tunnel overlap":     {extra("-local-cidrs=198.18.0.0/16"), "overlaps -local-cidrs"},
		"tunnel v6 size":     {extra("-tunnel-ipv6=fd00::/48"), "must be a /64"},
		"both off":           {extra("-tunnel-ipv4=", "-tunnel-ipv6="), "both tunnel families are off"},
		"no gateway":         {extra("-gateway-service="), "-gateway-service is required"},
		"window malformed":   {extra("-evict-window=25:00-01:00"), "-evict-window"},
		"window empty span":  {extra("-evict-window=03:00-03:00"), "-evict-window"},
	} {
		if err := parseController(t, tt.args...).Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want it to contain %q", name, err, tt.want)
		}
	}
	if r, err := parseController(t, extra("-evict-window=22:00-04:00")...).Resolve(); err != nil || r.EvictWindow.String() != "22:00-04:00" {
		t.Errorf("-evict-window: %+v, %v", r, err)
	}
	if err := parseController(t, extra("-listen=127.0.0.1:8443")...).Validate(); err != nil {
		t.Errorf("host:port listen rejected: %v", err)
	}

	self := extra("-tls-mode=self", "-tls-dns-names=svc,svc.ns.svc", "-webhook-configs=podexit-ns", "-tls-dir=")
	if r, err := parseController(t, self...).Resolve(); err != nil || r.Flags.TLSSecret != "podexit-controller-self-tls" || len(r.Flags.TLSDNSNames) != 2 {
		t.Errorf("self mode: %+v, %v", r, err)
	}
	for name, tt := range map[string]struct {
		args []string
		want string
	}{
		"unknown mode":       {extra("-tls-mode=cert"), "-tls-mode"},
		"self without names": {extra("-tls-mode=self", "-webhook-configs=a"), "-tls-dns-names is required"},
		"self without hooks": {extra("-tls-mode=self", "-tls-dns-names=a"), "-webhook-configs is required"},
		"bad name":           {extra("-tls-mode=self", "-tls-dns-names=A_b", "-webhook-configs=a"), "not a DNS name"},
		"bad secret":         {extra("-tls-mode=self", "-tls-dns-names=a", "-webhook-configs=a", "-tls-secret=A"), "-tls-secret"},
		"bad namespace":      {extra("-tls-mode=self", "-tls-dns-names=a", "-webhook-configs=a", "-tls-namespace=A"), "-tls-namespace"},
	} {
		if err := parseController(t, tt.args...).Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want it to contain %q", name, err, tt.want)
		}
	}
}

func TestControllerAndGatewayAgreeOnSharedConfig(t *testing.T) {
	shared := []string{"-gateway-service=gw.vpn.svc.cluster.local", "-image=img:1", "-local-cidrs=10.0.0.0/8,fd42::/55", "-pod-cidr-ipv4=10.42.0.0/16"}
	g := parseGateway(t, shared...)
	w := parseController(t, shared...)
	if !reflect.DeepEqual(g.Args(), w.Args()) || g.Digest("v1") != w.Digest("v1") {
		t.Errorf("gateway %v != controller %v", g.Args(), w.Args())
	}
	if g.Digest("v1") == g.Digest("v2") {
		t.Error("the digest ignores the version")
	}
	w2 := parseController(t, append(shared, "-tunnel-mtu=1400")...)
	if g.Digest("v1") == w2.Digest("v1") {
		t.Error("the digest ignores a shared flag")
	}
	// Flags that are not shared leave the digest alone.
	w3 := parseController(t, append(shared, "-evict-interval=1m", "-deny-privileged=false")...)
	if g.Digest("v1") != w3.Digest("v1") {
		t.Error("the digest covers a controller only flag")
	}
}

// The wire digest covers what client and gateway must agree on for the traffic and
// nothing else, so a release or an unrelated flag leaves it alone.
func TestWireDigest(t *testing.T) {
	shared := []string{"-gateway-service=gw.vpn.svc.cluster.local", "-image=img:1", "-local-cidrs=10.0.0.0/8,fd42::/55", "-pod-cidr-ipv4=10.42.0.0/16"}
	base := parseController(t, shared...).WireDigest()
	if g := parseGateway(t, shared...).WireDigest(); g != base {
		t.Errorf("gateway %s, controller %s", g, base)
	}
	for name, extra := range map[string][]string{
		"image":   {"-image=img:2"},
		"cidrs":   {"-local-cidrs=10.0.0.0/8"},
		"timeout": {"-tunnel-timeout=1m"},
		"domain":  {"-cluster-domain=example.org"},
		"service": {"-gateway-service=other.vpn.svc.cluster.local"},
	} {
		if got := parseController(t, append(slices.Clone(shared), extra...)...).WireDigest(); got != base {
			t.Errorf("%s changes the wire digest", name)
		}
	}
	for name, extra := range map[string][]string{
		"driver": {"-tunnel-driver=gue"},
		"port":   {"-fou-port-ipv4=6000"},
		"vni":    {"-vxlan-id=7"},
		"mtu":    {"-tunnel-mtu=1400"},
		"tunnel": {"-tunnel-ipv6="},
		"pod":    {"-pod-cidr-ipv4=10.44.0.0/16", "-tunnel-ipv4=198.18.0.0/15"},
		"outer":  {"-tunnel-outer-family=ipv6"},
	} {
		if got := parseController(t, append(slices.Clone(shared), extra...)...).WireDigest(); got == base {
			t.Errorf("%s leaves the wire digest alone", name)
		}
	}
}

func writeNameservers(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nameservers")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGatewayDNSFromFile(t *testing.T) {
	file := writeNameservers(t, "10.43.0.10\nfd43::a\n")
	direct := []string{"-exit=direct", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports="}

	// The file is read while -dns-kubernetes is empty.
	r, err := parseGateway(t, withArgs("-dns-kubernetes=", "-dns-kubernetes-file="+file)...).Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Addr{netip.MustParseAddr("10.43.0.10"), netip.MustParseAddr("fd43::a")}; !slices.Equal(r.DNSKubernetes, want) {
		t.Errorf("DNSKubernetes = %v, want %v", r.DNSKubernetes, want)
	}
	if r.DNSUpstream != netip.MustParseAddrPort("127.0.0.1:53") {
		t.Errorf("vpn mode upstream = %v", r.DNSUpstream)
	}

	// An explicit -dns-kubernetes wins over the file.
	r, err = parseGateway(t, withArgs("-dns-kubernetes-file="+writeNameservers(t, "127.0.0.1\n"))...).Resolve()
	if err != nil || len(r.DNSKubernetes) != 2 {
		t.Errorf("explicit list: %v %v", r.DNSKubernetes, err)
	}

	// Direct mode without -dns-upstream takes the first address, a set value wins.
	r, err = parseGateway(t, withArgs(append([]string{"-dns-kubernetes=", "-dns-kubernetes-file=" + file}, direct...)...)...).Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if r.DNSUpstream != netip.MustParseAddrPort("10.43.0.10:53") {
		t.Errorf("direct mode upstream = %v", r.DNSUpstream)
	}
	r, err = parseGateway(t, withArgs(append([]string{"-dns-kubernetes=", "-dns-kubernetes-file=" + file, "-dns-upstream=1.1.1.1"}, direct...)...)...).Resolve()
	if err != nil || r.DNSUpstream != netip.MustParseAddrPort("1.1.1.1:53") {
		t.Errorf("explicit upstream: %v %v", r.DNSUpstream, err)
	}

	for name, content := range map[string]string{"empty": "\n", "loopback": "127.0.0.53\n", "loopback v6": "::1\n", "name": "kube-dns\n"} {
		_, err := parseGateway(t, withArgs("-dns-kubernetes=", "-dns-kubernetes-file="+writeNameservers(t, content))...).Resolve()
		if err == nil || !strings.Contains(err.Error(), "-dns-kubernetes-file") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := parseGateway(t, withArgs("-dns-kubernetes=", "-dns-kubernetes-file=/nonexistent/nameservers")...).Resolve(); err == nil {
		t.Error("a missing file was accepted")
	}
}

// The default tunnel prefixes validate with no local CIDRs and with the networks of a
// typical cluster, and a ULA range that holds the IPv6 default is refused.
func TestDefaultTunnelWithLocalCIDRs(t *testing.T) {
	base := []string{
		"-gateway-service=gw.vpn.svc.cluster.local", "-image=example.com/podexit:1", "-routed-namespaces=vpn",
		"-pod-cidr-ipv4=10.42.0.0/16", "-dns-kubernetes=10.43.0.10",
	}
	for _, local := range []string{"", "10.42.0.0/16,10.43.0.0/16,192.168.1.0/24"} {
		if err := parseGateway(t, append(append([]string(nil), base...), "-local-cidrs="+local)...).Validate(); err != nil {
			t.Errorf("default tunnel prefixes with -local-cidrs=%q: %v", local, err)
		}
	}
	err := parseGateway(t, append(append([]string(nil), base...), "-local-cidrs=fc00::/7")...).Validate()
	if err == nil || !strings.Contains(err.Error(), "overlaps -local-cidrs") {
		t.Errorf("-local-cidrs=fc00::/7: err = %v, want an overlap with the IPv6 default", err)
	}
}
