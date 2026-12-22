// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest && linux

package nft

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// netns is a named network namespace. The tests need root, ip and nft, which the
// test-netns Makefile target provides in a privileged container.
type netns struct {
	t    *testing.T
	name string
	fd   int
}

func newNetns(t *testing.T, name string) *netns {
	t.Helper()
	name = "pxt-" + name
	_ = exec.Command("ip", "netns", "del", name).Run()
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		t.Fatalf("ip netns add: %v: %s", err, out)
	}
	fd, err := unix.Open("/var/run/netns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := &netns{t: t, name: name, fd: fd}
	t.Cleanup(func() {
		_ = unix.Close(fd)
		_ = exec.Command("ip", "netns", "del", name).Run()
	})
	n.ip("link", "set", "lo", "up")
	return n
}

// do runs fn on a thread that lives in the namespace. Children and sockets made
// by fn belong to the namespace.
func (n *netns) do(fn func()) {
	n.t.Helper()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = unix.Close(orig) }()
		if err := unix.Setns(n.fd, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			done <- err
			return
		}
		fn()
		// A thread that cannot return stays locked and ends with the goroutine.
		if err := unix.Setns(orig, unix.CLONE_NEWNET); err == nil {
			runtime.UnlockOSThread()
		}
		done <- nil
	}()
	if err := <-done; err != nil {
		n.t.Fatal(err)
	}
}

func (n *netns) run(name string, args ...string) string {
	n.t.Helper()
	var out []byte
	var err error
	n.do(func() { out, err = exec.Command(name, args...).CombinedOutput() })
	if err != nil {
		n.t.Fatalf("%s %s in %s: %v: %s", name, strings.Join(args, " "), n.name, err, out)
	}
	return string(out)
}

func (n *netns) ip(args ...string) { n.t.Helper(); n.run("ip", args...) }

// ruleset is the parsed output of nft -j list ruleset.
func (n *netns) ruleset() []map[string]json.RawMessage {
	n.t.Helper()
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(n.run("nft", "-j", "list", "ruleset")), &doc); err != nil {
		n.t.Fatal(err)
	}
	return doc.Nftables
}

// tables lists the tables as "family name".
func (n *netns) tables() []string {
	n.t.Helper()
	var out []string
	for _, item := range n.ruleset() {
		raw, ok := item["table"]
		if !ok {
			continue
		}
		var tb struct{ Family, Name string }
		if err := json.Unmarshal(raw, &tb); err != nil {
			n.t.Fatal(err)
		}
		out = append(out, tb.Family+" "+tb.Name)
	}
	return out
}

func (n *netns) table(family, name string) string {
	n.t.Helper()
	return n.run("nft", "list", "table", family, name)
}

// pair connects two namespaces with a veth pair named eth0 on both sides.
func pair(t *testing.T, a, b *netns, addrA, addrB string, more ...string) {
	t.Helper()
	a.ip("link", "add", "eth0", "type", "veth", "peer", "name", "peth0", "netns", b.name)
	b.ip("link", "set", "peth0", "name", "eth0")
	a.ip("addr", "add", addrA, "dev", "eth0")
	b.ip("addr", "add", addrB, "dev", "eth0")
	for _, extra := range more {
		b.ip("addr", "add", extra, "dev", "eth0")
	}
	a.ip("link", "set", "eth0", "up")
	b.ip("link", "set", "eth0", "up")
}

func mustContain(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("rule set lacks %q", p)
		}
	}
}

func TestApplyGatewayCases(t *testing.T) {
	gw := newNetns(t, "gwcases")
	// A table of someone else must survive every apply.
	gw.run("nft", "add", "table", "inet", "other")
	gw.run("nft", "add", "chain", "inet", "other", "c", "{ type filter hook input priority 10; }")
	gw.run("nft", "add", "rule", "inet", "other", "c", "counter")

	cases := map[string]func(*GatewaySpec){
		"fou":      func(*GatewaySpec) {},
		"no peers": func(s *GatewaySpec) { s.Peers = nil },
		"ipv6 off": func(s *GatewaySpec) { s.IPv6Available = false },
		"gue outer v6": func(s *GatewaySpec) {
			s.Driver, s.OuterFamily = tunnel.GUE, addr.IPv6
			s.TunnelPorts = []tunnel.Port{{Proto: "udp", Number: 5557}}
			s.Peers = []Peer{
				{PodIP: a("fd00:42::5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5"), Device4: "pxa", Device6: "pxa"},
				{PodIP: a("fd00:42::9"), IPv6: a("fd00:172:16::1234:9"), Device6: "pxb"},
			}
		},
		"ipip": func(s *GatewaySpec) {
			s.Driver, s.TunnelPorts = tunnel.IPIP, nil
			s.Peers = []Peer{{PodIP: a("10.42.0.5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5"), Device4: "pxa", Device6: "pxa"}}
		},
		"vxlan": func(s *GatewaySpec) {
			s.Driver, s.VXLANDevice = tunnel.VXLAN, "podexit0"
			s.TunnelPorts = []tunnel.Port{{Proto: "udp", Number: 4789}}
			s.Peers = []Peer{
				{PodIP: a("10.42.0.5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5")},
				{PodIP: a("10.42.1.9"), IPv4: a("198.18.1.9")},
			}
		},
		"forwards": func(s *GatewaySpec) {
			s.Forwards = []Forward{
				{Proto: "tcp", Port: 6517, Family: addr.IPv4, Target: a("198.18.0.5")},
				{Proto: "udp", Port: 6517, Family: addr.IPv6, Target: a("fd00:172:16::1234:5")},
			}
		},
		"snat": func(s *GatewaySpec) {
			s.NAT, s.SNATIPv4, s.SNATIPv6 = config.NATSNAT, a("192.0.2.10"), a("2001:db8::10")
			s.MSSClamp = false
		},
		"nat none": func(s *GatewaySpec) { s.NAT = config.NATNone },
		"direct": func(s *GatewaySpec) {
			s.Exit, s.ExitInterface = config.ExitDirect, ""
		},
		"peer traffic": func(s *GatewaySpec) { s.PeerTraffic = peerTrafficSample() },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			s := gatewaySpec()
			mod(&s)
			// Twice: the second apply replaces the table of the first.
			for range 2 {
				if err := ApplyGateway(gw.fd, s); err != nil {
					t.Fatal(err)
				}
			}
			if got := strings.Join(gw.tables(), ","); got != "inet other,inet podexit" && got != "inet podexit,inet other" {
				t.Errorf("tables = %s", got)
			}
			mustContain(t, gw.table("inet", "other"), "counter")
			text := gw.table("inet", "podexit")
			mustContain(t, text, "chain forward", "chain input", "chain output", "chain prerouting")
		})
	}
}

func TestApplyGatewayRulesDecode(t *testing.T) {
	gw := newNetns(t, "gwdecode")
	s := gatewaySpec()
	s.Driver, s.VXLANDevice = tunnel.VXLAN, "podexit0"
	s.TunnelPorts = []tunnel.Port{{Proto: "udp", Number: 4789}}
	s.Peers = []Peer{{PodIP: a("10.42.0.5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5")}}
	s.IPv6Available = false
	s.PeerTraffic = peerTrafficSample()
	if err := ApplyGateway(gw.fd, s); err != nil {
		t.Fatal(err)
	}
	mustContain(t, gw.table("inet", "podexit"),
		"@th,224,16 0x800 ip saddr . @th,336,32 @vxlan_src4 accept",
		"@th,224,16 0x86dd ip saddr . @th,304,128 @vxlan_src6 accept",
		"reject with icmpv6 admin-prohibited",
		"meta mark set ip saddr map @peer_workload4",
		"meta mark . ip daddr @peer_allow4 meta mark set meta mark & 0x0000ffff accept",
		"tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu",
		"masquerade",
	)
}

func TestApplyGatewayL3Decode(t *testing.T) {
	gw := newNetns(t, "gwl3")
	if err := ApplyGateway(gw.fd, gatewaySpec()); err != nil {
		t.Fatal(err)
	}
	mustContain(t, gw.table("inet", "podexit"),
		"iifname . ip saddr != @tunnel_src4 drop",
		"ct state invalid drop",
		"dnat ip to :5353",
	)
}

func TestApplyGatewayRejectsBadSpec(t *testing.T) {
	gw := newNetns(t, "gwbad")
	if err := ApplyGateway(gw.fd, gatewaySpec()); err != nil {
		t.Fatal(err)
	}
	s := gatewaySpec()
	s.ControlPort = 0
	if err := ApplyGateway(gw.fd, s); err == nil {
		t.Fatal("want an error")
	}
	if got := gw.tables(); len(got) != 1 {
		t.Errorf("a failed apply must keep the old table, tables = %v", got)
	}
}

func listen(t *testing.T, n *netns, address string) net.PacketConn {
	t.Helper()
	var pc net.PacketConn
	var err error
	n.do(func() { pc, err = net.ListenPacket("udp", address) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

// send sends payload from src (an address of from) to dst and returns the error
// of the send call.
func send(from *netns, src, dst string, payload []byte) error {
	var err error
	from.do(func() {
		var conn *net.UDPConn
		laddr := &net.UDPAddr{IP: net.ParseIP(src)}
		raddr, e := net.ResolveUDPAddr("udp", dst)
		if e != nil {
			err = e
			return
		}
		conn, err = net.DialUDP("udp", laddr, raddr)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, err = conn.Write(payload)
	})
	return err
}

// listenTCP accepts and closes connections on address inside n.
func listenTCP(t *testing.T, n *netns, address string) net.Listener {
	t.Helper()
	var ln net.Listener
	var err error
	n.do(func() { ln, err = net.Listen("tcp", address) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return ln
}

// connects reports whether a TCP connection from src (an address of from) to dst
// completes. A dropped SYN shows as a timeout.
func connects(from *netns, src, dst string) bool {
	var ok bool
	from.do(func() {
		d := net.Dialer{Timeout: 300 * time.Millisecond}
		if src != "" {
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
		}
		c, err := d.Dial("tcp", dst)
		if err == nil {
			_ = c.Close()
			ok = true
		}
	})
	return ok
}

func received(pc net.PacketConn) bool {
	_ = pc.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 2048)
	_, _, err := pc.ReadFrom(buf)
	return err == nil
}

func TestGatewayControlPortAcceptsTCPFromAnySource(t *testing.T) {
	gw, peer := newNetns(t, "gwctl"), newNetns(t, "peerctl")
	pair(t, gw, peer, "10.42.0.1/24", "10.42.0.5/24", "10.42.0.77/24")
	s := gatewaySpec()
	s.Peers = []Peer{{PodIP: a("10.42.0.5"), IPv4: a("198.18.0.5"), Device4: "pxa4"}}
	if err := ApplyGateway(gw.fd, s); err != nil {
		t.Fatal(err)
	}
	listenTCP(t, gw, "10.42.0.1:4790")
	listenTCP(t, gw, "10.42.0.1:4791")
	udp := listen(t, gw, "10.42.0.1:4790")

	for _, src := range []string{"10.42.0.5", "10.42.0.77"} {
		if !connects(peer, src, "10.42.0.1:4790") {
			t.Errorf("control port: %s must get through", src)
		}
	}
	if connects(peer, "10.42.0.5", "10.42.0.1:4791") {
		t.Error("another port must be dropped")
	}
	if err := send(peer, "10.42.0.5", "10.42.0.1:4790", []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if received(udp) {
		t.Error("UDP on the control port must be dropped")
	}

	// Without the table of the gateway the packets pass, so the drops are the rules.
	gw.run("nft", "delete", "table", "inet", "podexit")
	if !connects(peer, "10.42.0.5", "10.42.0.1:4791") {
		t.Error("without the table the connection must get through")
	}
}

// vxlanPacket is a VXLAN datagram with an inner Ethernet frame of the given
// ethertype and an inner source address at the place of the IP header.
func vxlanPacket(ethertype uint16, innerSrc netip.Addr) []byte {
	p := make([]byte, 8+14+40+8)
	p[0] = 0x08
	p[8+12], p[8+13] = byte(ethertype>>8), byte(ethertype)
	ip := p[8+14:]
	switch ethertype {
	case 0x0800:
		ip[0] = 0x45
		copy(ip[12:], innerSrc.AsSlice())
	case 0x86dd:
		ip[0] = 0x60
		copy(ip[8:], innerSrc.AsSlice())
	}
	return p
}

func TestGatewayVXLANInnerSourceCheck(t *testing.T) {
	gw, peer := newNetns(t, "gwvx"), newNetns(t, "peervx")
	pair(t, gw, peer, "10.42.0.1/24", "10.42.0.5/24", "10.42.0.6/24")
	s := gatewaySpec()
	s.Driver, s.VXLANDevice = tunnel.VXLAN, "podexit0"
	s.TunnelPorts = []tunnel.Port{{Proto: "udp", Number: 4789}}
	s.Peers = []Peer{
		{PodIP: a("10.42.0.5"), IPv4: a("198.18.0.5"), IPv6: a("fd00:172:16::1234:5")},
		{PodIP: a("10.42.0.6"), IPv4: a("198.18.0.6")},
	}
	if err := ApplyGateway(gw.fd, s); err != nil {
		t.Fatal(err)
	}
	vx := listen(t, gw, "10.42.0.1:4789")

	cases := []struct {
		name  string
		outer string
		pkt   []byte
		want  bool
	}{
		{"own inner v4", "10.42.0.5", vxlanPacket(0x0800, a("198.18.0.5")), true},
		{"own inner v6", "10.42.0.5", vxlanPacket(0x86dd, a("fd00:172:16::1234:5")), true},
		{"other peer inner v4", "10.42.0.6", vxlanPacket(0x0800, a("198.18.0.6")), true},
		{"spoofed inner v4 of another peer", "10.42.0.5", vxlanPacket(0x0800, a("198.18.0.6")), false},
		{"spoofed inner v4 outside the prefix", "10.42.0.5", vxlanPacket(0x0800, a("198.18.9.9")), false},
		{"inner v6 the peer has not", "10.42.0.6", vxlanPacket(0x86dd, a("fd00:172:16::1234:5")), false},
		{"spoofed inner v6", "10.42.0.5", vxlanPacket(0x86dd, a("fd00:172:16::1234:6")), false},
		{"other ethertype", "10.42.0.5", vxlanPacket(0x0806, a("198.18.0.5")), false},
		{"outer source not a peer", "10.42.0.77", vxlanPacket(0x0800, a("198.18.0.5")), false},
	}
	peer.ip("addr", "add", "10.42.0.77/24", "dev", "eth0")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := send(peer, c.outer, "10.42.0.1:4789", c.pkt); err != nil {
				t.Fatal(err)
			}
			if got := received(vx); got != c.want {
				t.Errorf("received = %v, want %v", got, c.want)
			}
		})
	}
}

// sendErr reports whether the send is refused locally, which is what a drop in
// the output hook looks like to the sender.
func sendErr(from *netns, dst string) error {
	err := send(from, "", dst, []byte("x"))
	if err != nil && !errors.Is(err, syscall.EPERM) {
		from.t.Fatalf("send to %s: %v", dst, err)
	}
	return err
}

func TestApplyClientLock(t *testing.T) {
	cl := newNetns(t, "client")
	cl.ip("link", "add", "eth0", "type", "dummy")
	cl.ip("addr", "add", "10.42.9.2/16", "dev", "eth0")
	cl.ip("link", "set", "eth0", "up")
	cl.ip("route", "add", "default", "dev", "eth0")
	cl.run("nft", "add", "table", "inet", "other")

	s := ClientSpec{
		GatewayIPs:    []netip.Addr{a("192.0.2.50")},
		TunnelPorts:   []uint16{5555},
		ClusterCIDRs:  []netip.Prefix{pf("10.42.0.0/16")},
		TunnelDevices: []string{"podexit4"},
	}
	if sendErr(cl, "203.0.113.9:9") != nil {
		t.Fatal("without the lock the send must work")
	}
	for range 2 {
		if err := ApplyClient(cl.fd, s); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(cl.tables(), ","); got != "inet other,inet podexit-client" && got != "inet podexit-client,inet other" {
		t.Errorf("tables = %s", got)
	}

	for dst, wantBlocked := range map[string]bool{
		"203.0.113.9:9":   true,
		"192.0.2.51:5555": true,
		"192.0.2.50:9999": true,
		"192.0.2.50:4790": true,
		"192.0.2.40:5555": true,
		"192.0.2.50:5555": false,
		"10.42.5.5:80":    false,
		"127.0.0.1:9":     false,
	} {
		err := sendErr(cl, dst)
		if (err != nil) != wantBlocked {
			t.Errorf("send to %s: err = %v, blocked want %v", dst, err, wantBlocked)
		}
	}

	// A reapply with another spec replaces the allowed set.
	s.GatewayIPs = []netip.Addr{a("192.0.2.51")}
	if err := ApplyClient(cl.fd, s); err != nil {
		t.Fatal(err)
	}
	if sendErr(cl, "192.0.2.50:5555") == nil {
		t.Error("the old gateway must be blocked after the reapply")
	}
	if sendErr(cl, "192.0.2.51:5555") != nil {
		t.Error("the new gateway must be reachable after the reapply")
	}
	text := cl.table("inet", "podexit-client")
	mustContain(t, text, "policy drop", "ip daddr @cluster4 accept", "ip6 daddr @nd_dests accept")
}

// noRPFilter turns the reverse path filter off, so the lab routes are enough.
func (n *netns) noRPFilter() {
	n.t.Helper()
	n.run("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
}

// A flow that is established through the exit must not leave through the pod
// interface when the route of the exit disappears.
func TestGatewayEstablishedFlowDoesNotFallThroughToPodInterface(t *testing.T) {
	gw, cl, inet, pod := newNetns(t, "gwest"), newNetns(t, "clest"), newNetns(t, "inest"), newNetns(t, "podest")
	for _, n := range []*netns{gw, cl, inet, pod} {
		n.noRPFilter()
	}
	gw.run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	// The client reaches the gateway over pxa4, the exit wg0 leads to the internet
	// and eth0 to the pod network, where a fallback default route points.
	pair := func(a *netns, devA, addrA string, b *netns, devB, addrB string) {
		a.ip("link", "add", devA, "type", "veth", "peer", "name", devB, "netns", b.name)
		a.ip("addr", "add", addrA, "dev", devA)
		b.ip("addr", "add", addrB, "dev", devB)
		a.ip("link", "set", devA, "up")
		b.ip("link", "set", devB, "up")
	}
	pair(gw, "pxa4", "10.88.0.1/24", cl, "eth0", "10.88.0.5/24")
	pair(gw, "wg0", "192.0.2.1/30", inet, "eth0", "192.0.2.2/30")
	pair(gw, "eth0", "10.42.0.1/24", pod, "eth0", "10.42.0.99/24")
	cl.ip("addr", "add", "198.18.0.5/32", "dev", "lo")
	cl.ip("route", "add", "default", "via", "10.88.0.1", "src", "198.18.0.5")
	gw.ip("route", "add", "198.18.0.5/32", "dev", "pxa4")
	gw.ip("route", "add", "default", "via", "192.0.2.2", "dev", "wg0", "metric", "100")
	gw.ip("route", "add", "default", "via", "10.42.0.99", "dev", "eth0", "metric", "200")
	inet.ip("addr", "add", "203.0.113.9/32", "dev", "lo")
	inet.ip("route", "add", "198.18.0.0/16", "via", "192.0.2.1")
	pod.ip("addr", "add", "203.0.113.9/32", "dev", "lo")
	pod.ip("route", "add", "198.18.0.0/16", "via", "10.42.0.1")

	s := gatewaySpec()
	s.ExitInterface, s.NAT = "wg0", config.NATNone
	if err := ApplyGateway(gw.fd, s); err != nil {
		t.Fatal(err)
	}
	server := listen(t, inet, "203.0.113.9:7000")
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = server.WriteTo(buf[:n], from)
		}
	}()
	fallback := listen(t, pod, "203.0.113.9:7000")

	var conn *net.UDPConn
	cl.do(func() {
		var err error
		conn, err = net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("198.18.0.5"), Port: 40000}, &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 7000})
		if err != nil {
			t.Error(err)
		}
	})
	if conn == nil {
		return
	}
	defer func() { _ = conn.Close() }()
	roundTrip := func() bool {
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, err := conn.Read(make([]byte, 8))
		return err == nil
	}
	if !roundTrip() {
		t.Fatal("the flow through the exit must work")
	}
	if received(fallback) {
		t.Fatal("nothing may reach the pod network while the exit route exists")
	}

	gw.ip("route", "del", "default", "dev", "wg0")
	if roundTrip() {
		t.Error("the established flow must not get an answer without the exit route")
	}
	if received(fallback) {
		t.Error("the packet of the established flow left through the pod interface")
	}

	// A control: without the table of the gateway the same packet takes the fallback.
	gw.run("nft", "delete", "table", "inet", "podexit")
	_, _ = conn.Write([]byte("x"))
	if !received(fallback) {
		t.Error("without the table the packet must take the fallback route")
	}
}

// Tunnel packets are accepted by the device of the peer and its tunnel address
// only, so a pod cannot reach the DNS forwarder with the address of another. The
// control server is served on the pod interface only, never through the tunnel.
func TestGatewayInputChecksTunnelSource(t *testing.T) {
	gw, cl := newNetns(t, "gwin"), newNetns(t, "clin")
	gw.noRPFilter()
	cl.noRPFilter()
	gw.ip("link", "add", "pxa4", "type", "veth", "peer", "name", "eth0", "netns", cl.name)
	gw.ip("addr", "add", "10.88.0.1/24", "dev", "pxa4")
	gw.ip("addr", "add", "198.19.0.1/32", "dev", "lo")
	gw.ip("link", "set", "pxa4", "up")
	gw.ip("route", "add", "198.18.0.0/16", "dev", "pxa4")
	cl.ip("addr", "add", "10.88.0.5/24", "dev", "eth0")
	cl.ip("addr", "add", "198.18.0.5/32", "dev", "eth0")
	cl.ip("addr", "add", "198.18.0.77/32", "dev", "eth0")
	cl.ip("link", "set", "eth0", "up")
	cl.ip("route", "add", "198.19.0.1/32", "via", "10.88.0.1")

	s := gatewaySpec()
	if err := ApplyGateway(gw.fd, s); err != nil {
		t.Fatal(err)
	}
	listenTCP(t, gw, "198.19.0.1:4790")
	dns := listen(t, gw, "198.19.0.1:5353")
	for _, c := range []struct {
		name, src string
		want      bool
	}{
		{"control from the peer is not served over the tunnel", "198.18.0.5", false},
		{"control with a foreign source", "198.18.0.77", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := connects(cl, c.src, "198.19.0.1:4790"); got != c.want {
				t.Errorf("connected = %v, want %v", got, c.want)
			}
		})
	}
	for _, c := range []struct {
		name, src string
		want      bool
	}{
		{"dns from the peer", "198.18.0.5", true},
		{"dns with a foreign source", "198.18.0.77", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := send(cl, c.src, "198.19.0.1:5353", []byte("x")); err != nil {
				t.Fatal(err)
			}
			if got := received(dns); got != c.want {
				t.Errorf("received = %v, want %v", got, c.want)
			}
		})
	}
	gw.run("nft", "delete", "table", "inet", "podexit")
	if !connects(cl, "198.18.0.77", "198.19.0.1:4790") {
		t.Error("without the table the foreign source must get through")
	}
}

// The peer group lives in the packet mark while the rules decide. No group mark
// may be left on a packet that passed, since later hooks and the route lookup of
// the tunnel read the mark.
func TestGatewayPeerTrafficLeavesNoMark(t *testing.T) {
	gw, c1, c2 := newNetns(t, "gwmk"), newNetns(t, "c1mk"), newNetns(t, "c2mk")
	for _, n := range []*netns{gw, c1, c2} {
		n.noRPFilter()
	}
	gw.run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	for i, c := range []*netns{c1, c2} {
		dev, tun, sub := []string{"pxa4", "pxb4"}[i], []string{"198.18.0.5", "198.18.1.9"}[i], "10.88."+strconv.Itoa(i)
		gw.ip("link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", c.name)
		gw.ip("addr", "add", sub+".1/24", "dev", dev)
		gw.ip("link", "set", dev, "up")
		gw.ip("route", "add", tun+"/32", "dev", dev)
		c.ip("addr", "add", sub+".5/24", "dev", "eth0")
		c.ip("addr", "add", tun+"/32", "dev", "eth0")
		c.ip("link", "set", "eth0", "up")
		c.ip("route", "add", "default", "via", sub+".1", "src", tun)
	}
	// A table of another program that counts the packets with a mark at the end of
	// the forward path.
	gw.run("nft", "add", "table", "inet", "other")
	gw.run("nft", "add", "chain", "inet", "other", "post", "{ type filter hook postrouting priority 300; }")
	gw.run("nft", "add", "rule", "inet", "other", "post", "ip", "daddr", "198.18.1.9", "meta", "mark", "!=", "0", "counter")
	gw.run("nft", "add", "rule", "inet", "other", "post", "ip", "daddr", "198.18.1.9", "counter")

	s := gatewaySpec()
	s.NAT = config.NATNone
	s.PeerTraffic = PeerTraffic{Groups: []PeerGroup{{
		Scope: annot.ScopeNamespace, Name: "vpn",
		Members:   []netip.Addr{a("198.18.0.5"), a("198.18.1.9")},
		Receivers: []netip.Addr{a("198.18.0.5"), a("198.18.1.9")},
	}}}
	if err := ApplyGateway(gw.fd, s); err != nil {
		t.Fatal(err)
	}
	pc := listen(t, c2, "198.18.1.9:9000")
	if err := send(c1, "198.18.0.5", "198.18.1.9:9000", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if !received(pc) {
		t.Fatal("peer traffic inside the group must pass")
	}
	text := gw.table("inet", "other")
	if !regexp.MustCompile(`meta mark != 0x0+ counter packets 0 `).MatchString(text) ||
		!regexp.MustCompile(`daddr 198\.18\.1\.9 counter packets 1 `).MatchString(text) {
		t.Errorf("the packet carried a mark after the forward path or was not counted:\n%s", text)
	}
}

// linkLocal returns the link-local address of dev. Duplicate address detection keeps it
// tentative for a second or more, longer on a loaded CI runner, so it waits up to 10s.
func (n *netns) linkLocal(dev string) string {
	n.t.Helper()
	for range 100 {
		f := strings.Fields(n.run("ip", "-6", "-o", "addr", "show", "dev", dev, "scope", "link"))
		for i, w := range f {
			if w == "inet6" && i+1 < len(f) && !strings.Contains(n.run("ip", "-6", "-o", "addr", "show", "dev", dev, "tentative"), "inet6") {
				addr, _, _ := strings.Cut(f[i+1], "/")
				return addr
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	n.t.Fatalf("no link-local address on %s of %s", dev, n.name)
	return ""
}

// The lock lets neighbour discovery through and nothing else toward a link-local
// address of the pod interface, so a neighbor pod cannot be used outside the tunnel.
func TestClientLockLinkLocal(t *testing.T) {
	cl, nb := newNetns(t, "cllk"), newNetns(t, "nblk")
	for _, n := range []*netns{cl, nb} {
		n.run("sysctl", "-qw", "net.ipv6.conf.default.accept_dad=0")
	}
	pair(t, cl, nb, "fd00:42::1/64", "fd00:42::7/64")
	cl.ip("link", "set", "eth0", "up")
	nb.ip("link", "set", "eth0", "up")
	nbLL := nb.linkLocal("eth0")

	var ln net.Listener
	var err error
	nb.do(func() { ln, err = net.Listen("tcp6", "["+nbLL+"%eth0]:9000") })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	dial := func() error {
		var err error
		cl.do(func() {
			var c net.Conn
			if c, err = net.DialTimeout("tcp6", "["+nbLL+"%eth0]:9000", 500*time.Millisecond); err == nil {
				_ = c.Close()
			}
		})
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("without the lock the link-local connection must work: %v", err)
	}

	s := ClientSpec{
		GatewayIPs:    []netip.Addr{a("fd00:42::7")},
		TunnelPorts:   []uint16{5555},
		ClusterCIDRs:  []netip.Prefix{pf("fd00:43::/64")},
		TunnelDevices: []string{"podexit6"},
	}
	if err := ApplyClient(cl.fd, s); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err == nil {
		t.Error("TCP to a link-local address of the pod interface must be blocked")
	}

	// A cluster destination behind the neighbor needs the neighbor resolved: the
	// solicitation goes to the solicited-node multicast address.
	cl.ip("-6", "route", "add", "fd00:43::/64", "via", nbLL, "dev", "eth0")
	cl.ip("-6", "neigh", "flush", "dev", "eth0")
	if err := send(cl, "", "[fd00:43::9]:9", []byte("x")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if out := cl.run("ip", "-6", "neigh", "show", "to", nbLL, "dev", "eth0"); !strings.Contains(out, "lladdr") || strings.Contains(out, "FAILED") || strings.Contains(out, "INCOMPLETE") {
		t.Errorf("neighbour discovery must work through the lock, got %q", out)
	}
}

// sendProto sends a raw IP packet of the protocol from src to dst.
func sendProto(from *netns, src, dst string, proto string) error {
	var err error
	from.do(func() {
		var c *net.IPConn
		if c, err = net.DialIP("ip4:"+proto, &net.IPAddr{IP: net.ParseIP(src)}, &net.IPAddr{IP: net.ParseIP(dst)}); err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, err = c.Write(make([]byte, 40))
	})
	return err
}

// Only the gateway may send tunnel packets to the client: the tunnel device
// accepts every packet that reaches its port or protocol.
func TestClientInputAcceptsTunnelPacketsOfTheGatewayOnly(t *testing.T) {
	cl, other := newNetns(t, "clin"), newNetns(t, "othin")
	pair(t, cl, other, "10.42.0.1/24", "10.42.0.7/24", "10.42.0.77/24")
	cl.ip("link", "set", "eth0", "up")
	other.ip("link", "set", "eth0", "up")
	s := ClientSpec{
		GatewayIPs:      []netip.Addr{a("10.42.0.7")},
		TunnelPorts:     []uint16{4789},
		TunnelProtocols: []uint8{4},
		ClusterCIDRs:    []netip.Prefix{pf("10.42.0.0/16")},
		TunnelDevices:   []string{"podexit4"},
	}
	if err := ApplyClient(cl.fd, s); err != nil {
		t.Fatal(err)
	}
	vx := listen(t, cl, "10.42.0.1:4789")
	plain := listen(t, cl, "10.42.0.1:5000")
	var raw *net.IPConn
	var err error
	cl.do(func() { raw, err = net.ListenIP("ip4:4", &net.IPAddr{IP: net.ParseIP("10.42.0.1")}) })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	gotRaw := func() bool {
		_ = raw.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, _, err := raw.ReadFrom(make([]byte, 128))
		return err == nil
	}

	for _, c := range []struct {
		name, src string
		port      string
		pc        net.PacketConn
		want      bool
	}{
		{"vxlan port from the gateway", "10.42.0.7", "4789", vx, true},
		{"vxlan port from another pod", "10.42.0.77", "4789", vx, false},
		{"another port from another pod", "10.42.0.77", "5000", plain, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := send(other, c.src, "10.42.0.1:"+c.port, []byte("x")); err != nil {
				t.Fatal(err)
			}
			if got := received(c.pc); got != c.want {
				t.Errorf("received = %v, want %v", got, c.want)
			}
		})
	}
	t.Run("ipip from the gateway", func(t *testing.T) {
		if err := sendProto(other, "10.42.0.7", "10.42.0.1", "4"); err != nil {
			t.Fatal(err)
		}
		if !gotRaw() {
			t.Error("protocol 4 from the gateway must be delivered")
		}
	})
	t.Run("ipip from another pod", func(t *testing.T) {
		if err := sendProto(other, "10.42.0.77", "10.42.0.1", "4"); err != nil {
			t.Fatal(err)
		}
		if gotRaw() {
			t.Error("protocol 4 from another pod must be dropped")
		}
	})
}

// sendTo sends one packet to dst on network ("udp" or "ip6:ipv6-icmp"), with
// SO_BROADCAST set so that a broadcast destination reaches the output hook.
func sendTo(from *netns, network, dst string, payload []byte) error {
	var err error
	from.do(func() {
		d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1) }); err != nil {
				return err
			}
			return serr
		}}
		var conn net.Conn
		if conn, err = d.Dial(network, dst); err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, err = conn.Write(payload)
	})
	return err
}

// The lock drops the multicast and broadcast chatter of the pod interface (mDNS,
// DHCPv6, LLMNR, echo to all nodes, global scope multicast, IPv4 mDNS and limited
// broadcast), which would otherwise leave the pod outside the tunnel.
func TestClientLockDropsMulticast(t *testing.T) {
	cl, nb := newNetns(t, "clmc"), newNetns(t, "nbmc")
	pair(t, cl, nb, "10.42.0.1/24", "10.42.0.7/24")
	cl.ip("route", "add", "default", "dev", "eth0")
	cl.linkLocal("eth0")

	echo := []byte{128, 0, 0, 0, 0, 1, 0, 1}
	cases := []struct {
		name, network, dst string
		payload            []byte
	}{
		{"mDNS v6", "udp", "[ff02::fb%eth0]:5353", []byte("x")},
		{"DHCPv6", "udp", "[ff02::1:2%eth0]:547", []byte("x")},
		{"LLMNR v6", "udp", "[ff02::1:3%eth0]:5355", []byte("x")},
		{"echo to all nodes", "ip6:ipv6-icmp", "ff02::1%eth0", echo},
		{"global scope multicast", "udp", "[ff0e::1]:9", []byte("x")},
		{"mDNS v4", "udp", "224.0.0.251:5353", []byte("x")},
		{"limited broadcast", "udp", "255.255.255.255:9", []byte("x")},
	}
	for _, c := range cases {
		if err := sendTo(cl, c.network, c.dst, c.payload); err != nil {
			t.Fatalf("%s: without the lock the send must work: %v", c.name, err)
		}
	}

	s := ClientSpec{
		GatewayIPs:    []netip.Addr{a("10.42.0.7")},
		TunnelPorts:   []uint16{5555},
		ClusterCIDRs:  []netip.Prefix{pf("10.43.0.0/16")},
		TunnelDevices: []string{"podexit4"},
	}
	if err := ApplyClient(cl.fd, s); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if err := sendTo(cl, c.network, c.dst, c.payload); !errors.Is(err, syscall.EPERM) {
			t.Errorf("%s to %s: err = %v, want EPERM from the output drop", c.name, c.dst, err)
		}
	}
}

// Pods that may all reach each other need sets far larger than one netlink message
// and a batch larger than the default socket buffer.
func TestApplyGatewayLargeSets(t *testing.T) {
	const pods = 150
	n := newNetns(t, "large")
	s := gatewaySpec()
	s.Peers = nil
	for i := range pods {
		v6 := netip.AddrFrom16([16]byte{0xfd, 0, 1, 0x72, 0, 0x16, 15: byte(i + 2)})
		s.Peers = append(s.Peers, Peer{PodIP: netip.AddrFrom4([4]byte{10, 42, 1, byte(i + 2)}),
			IPv4: netip.AddrFrom4([4]byte{198, 18, 1, byte(i + 2)}), IPv6: v6,
			Device4: fmt.Sprintf("pe4%d", i), Device6: fmt.Sprintf("pe6%d", i)})
	}
	s.PeerTraffic = PeerTraffic{}
	for _, from := range s.Peers {
		for _, to := range s.Peers {
			if from.PodIP != to.PodIP {
				s.PeerTraffic.Pairs = append(s.PeerTraffic.Pairs, PeerPair{from.IPv4, to.IPv4}, PeerPair{from.IPv6, to.IPv6})
			}
		}
	}
	if err := ApplyGateway(n.fd, s); err != nil {
		t.Fatal(err)
	}

	conn, err := nftables.New(nftables.WithNetNSFd(n.fd))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{setPeerPairs + "4", setPeerPairs + "6"} {
		set, err := conn.GetSetByName(&nftables.Table{Name: "podexit", Family: nftables.TableFamilyINet}, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		elems, err := conn.GetSetElements(set)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := pods * (pods - 1); len(elems) != want {
			t.Errorf("%s: %d elements in the kernel, want %d", name, len(elems), want)
		}
	}
}

// The kernel hands the payload of a GUE packet to the inner protocol after the input
// hook, so a peer must not reach the other ports of the gateway that way. A plain
// socket on the tunnel port stands in for the fou module.
func TestGatewayGUEInputChecksInnerProtocol(t *testing.T) {
	gw, peer := newNetns(t, "gwgue"), newNetns(t, "peergue")
	pair(t, gw, peer, "10.42.0.1/24", "10.42.0.5/24")
	s := gatewaySpec()
	s.Driver = tunnel.GUE
	s.TunnelPorts = []tunnel.Port{{Family: addr.IPv4, Proto: "udp", Number: 5557}}
	if err := ApplyGateway(gw.fd, s); err != nil {
		t.Fatal(err)
	}
	port := listen(t, gw, "10.42.0.1:5557")
	for _, c := range []struct {
		name   string
		header []byte
		want   bool
	}{
		{"IPv4", []byte{0, 4, 0, 0}, true},
		{"IPv6", []byte{0, 41, 0, 0}, true},
		{"UDP", []byte{0, 17, 0, 0}, false},
		{"TCP", []byte{0, 6, 0, 0}, false},
		{"control message", []byte{0x20, 4, 0, 0}, false},
		{"version 1", []byte{0x45, 0, 0, 0}, false},
	} {
		if err := send(peer, "10.42.0.5", "10.42.0.1:5557", append(c.header, "payload"...)); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := received(port); got != c.want {
			t.Errorf("GUE %s: accepted = %v, want %v", c.name, got, c.want)
		}
	}
}

// A kernel without nft_connlimit answers ENOENT and refuses the whole batch. The
// dup statement, which the inet family lacks, stands in for the missing
// expression.
func TestApplyWithoutConnectionLimit(t *testing.T) {
	n := newNetns(t, "nolimit")
	chain := func(rules ...Rule) []Chain {
		return []Chain{{Name: "input", Type: "filter", Hook: "input", Policy: "accept", Rules: rules}}
	}
	table := Ruleset{Name: "main", Chains: chain(rule(Is(IIfName, "lo"), Accept))}
	limit := Ruleset{Name: "limit", Keep: true, Chains: chain()}
	apply := func(sets ...Ruleset) error {
		if len(sets) == 1 {
			return Apply(n.fd, sets...)
		}
		conn, err := nftables.New(nftables.WithNetNSFd(n.fd))
		if err != nil {
			return err
		}
		for _, rs := range sets {
			if err := compile(conn, rs); err != nil {
				return err
			}
		}
		conn.AddRule(&nftables.Rule{
			Table: &nftables.Table{Name: limit.Name, Family: nftables.TableFamilyINet},
			Chain: &nftables.Chain{Name: "input"},
			Exprs: []expr.Any{&expr.Dup{RegAddr: 1}},
		})
		return conn.Flush()
	}

	if err := applyLimited(apply, table, limit); err != nil {
		t.Fatalf("the gateway table is not applied: %v", err)
	}
	if got := n.tables(); len(got) != 1 || !strings.Contains(got[0], "main") {
		t.Errorf("tables %v, want the gateway table alone", got)
	}

	calls := 0
	other := func(...Ruleset) error { calls++; return unix.EOPNOTSUPP }
	if err := applyLimited(other, table, limit); !errors.Is(err, unix.EOPNOTSUPP) || calls != 1 {
		t.Errorf("error %v after %d calls, want the first one", err, calls)
	}
	// An ENOENT of the gateway table itself fails the second attempt as well.
	calls = 0
	gone := func(...Ruleset) error { calls++; return fmt.Errorf("attempt %d: %w", calls, unix.ENOENT) }
	if err := applyLimited(gone, table, limit); !errors.Is(err, unix.ENOENT) || calls != 2 {
		t.Errorf("error %v after %d calls, an error of the gateway table is swallowed", err, calls)
	}
}

// Apply keeps what a table with Keep collected in its dynamic sets, and does not
// add its rules a second time.
func TestApplyKeptTable(t *testing.T) {
	n := newNetns(t, "kept")
	rs := Ruleset{
		Name: "kept", Keep: true,
		Sets: []Set{{Name: "seen", Key: []KeyType{TypeIPv4}, Dynamic: true}},
		Chains: []Chain{{Name: "input", Type: "filter", Hook: "input", Priority: limitPriority, Policy: "accept",
			Rules: []Rule{rule(Is(IIfName, "lo"), Accept)}}},
	}
	if err := Apply(n.fd, rs); err != nil {
		t.Fatal(err)
	}
	n.run("nft", "add", "element", "inet", "kept", "seen", "{ 192.0.2.1 }")
	if err := Apply(n.fd, rs); err != nil {
		t.Fatal(err)
	}
	out := n.table("inet", "kept")
	if !strings.Contains(out, "192.0.2.1") {
		t.Errorf("the element of the dynamic set is gone:\n%s", out)
	}
	if got := strings.Count(out, `iifname "lo" accept`); got != 1 {
		t.Errorf("%d rules instead of one:\n%s", got, out)
	}
}

// Needs the kernel module nft_connlimit.
func TestGatewayConnectionLimit(t *testing.T) {
	const gwAddr = "198.19.0.1"
	gw := newNetns(t, "gwlim")
	// Two clients, each behind a veth that stands in for its tunnel device.
	client := func(name, dev, address string) *netns {
		n := newNetns(t, name)
		gw.ip("link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", n.name)
		gw.ip("addr", "add", gwAddr+"/32", "dev", dev)
		gw.ip("link", "set", dev, "up")
		gw.ip("route", "add", address+"/32", "dev", dev)
		n.ip("addr", "add", address+"/32", "dev", "eth0")
		n.ip("link", "set", "eth0", "up")
		n.ip("route", "add", gwAddr+"/32", "dev", "eth0")
		return n
	}
	busy := client("limbusy", "pxa4", "198.18.0.5")
	other := client("limother", "pxb4", "198.18.1.9")

	s := gatewaySpec()
	s.ConnectionLimit = 2
	apply := func() {
		t.Helper()
		if err := ApplyGateway(gw.fd, s); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	dns := net.JoinHostPort(gwAddr, strconv.Itoa(int(s.DNSPort)))
	listenTCP(t, gw, dns)

	// hold keeps a connection open for the rest of the test.
	hold := func(from *netns) bool {
		var ok bool
		from.do(func() {
			c, err := net.DialTimeout("tcp", dns, 300*time.Millisecond)
			if err == nil {
				t.Cleanup(func() { _ = c.Close() })
				ok = true
			}
		})
		return ok
	}
	for i := range 2 {
		if !hold(busy) {
			t.Fatalf("connection %d within the limit fails", i+1)
		}
	}
	if hold(busy) {
		t.Error("a connection above the limit must be dropped")
	}
	if !hold(other) {
		t.Error("the limit of one address must not hold another one")
	}
	apply()
	if hold(busy) {
		t.Error("another apply must not reset the count")
	}
}
