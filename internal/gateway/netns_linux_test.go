// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package gateway

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/api"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/route"
	"github.com/Ruakij/podexit/internal/sysctl"
	"github.com/Ruakij/podexit/internal/tunnel"
	"github.com/Ruakij/podexit/internal/tunnel/iptun"
	"github.com/Ruakij/podexit/internal/tunnel/nstest"
	"github.com/Ruakij/podexit/internal/tunnel/vxlan"
	corev1 "k8s.io/api/core/v1"
	kruntime "k8s.io/apimachinery/pkg/runtime"
)

// The lab has the gateway under test, two client pods and an exit on one segment.
// The exit stands for the internet behind the gateway: it holds the destination
// addresses and is the next hop of the default routes of the gateway.
var (
	exitPod = map[addr.Family]netip.Addr{addr.IPv4: netip.MustParseAddr("10.199.0.9"), addr.IPv6: netip.MustParseAddr("fd99::9")}
	netAddr = map[addr.Family]netip.Addr{addr.IPv4: netip.MustParseAddr("203.0.113.9"), addr.IPv6: netip.MustParseAddr("2001:db8::9")}
)

const echoPort = 7777

// countingTunnel counts the calls that change the kernel state.
type countingTunnel struct {
	tunnel.Driver
	mu                    sync.Mutex
	setups, adds, removes int
}

func (c *countingTunnel) SetupGateway(cfg tunnel.GatewayConfig) error {
	c.mu.Lock()
	c.setups++
	c.mu.Unlock()
	return c.Driver.SetupGateway(cfg)
}

func (c *countingTunnel) AddPeer(p tunnel.Peer) error {
	err := c.Driver.AddPeer(p)
	c.mu.Lock()
	c.adds++
	c.mu.Unlock()
	return err
}

func (c *countingTunnel) RemovePeer(p tunnel.Peer) error {
	err := c.Driver.RemovePeer(p)
	c.mu.Lock()
	c.removes++
	c.mu.Unlock()
	return err
}

func (c *countingTunnel) PeerDevices(p tunnel.Peer) (string, string) {
	if n, ok := c.Driver.(tunnel.PeerDeviceNamer); ok {
		return n.PeerDevices(p)
	}
	return "", ""
}

func (c *countingTunnel) counts() (setups, adds, removes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.setups, c.adds, c.removes
}

type env struct {
	t     *testing.T
	lab   *nstest.Lab
	exit  *nstest.NS
	cfg   *config.ResolvedGateway
	tun   *countingTunnel
	cs    *fake.Clientset
	done  chan error
	stop  context.CancelFunc
	netEc map[addr.Family]*nstest.Echo
}

func directConfig(t *testing.T, driver string) *config.ResolvedGateway {
	return testConfig(t, "-pod-cidr-ipv4=10.199.0.0/24", "-tunnel-ipv4=198.18.0.0/23", "-exit=direct", "-vpn-interface=", "-vpn-endpoints=", "-vpn-ports=",
		"-dns-upstream=1.1.1.1", "-peer-traffic=namespace", "-tunnel-driver="+driver)
}

func pod(t *testing.T, cfg *config.ResolvedGateway, name string, ip netip.Addr, opts ...podOpt) *corev1.Pod {
	t.Helper()
	return mkPod(name, ip.String(), 0, append([]podOpt{withAnn(annot.KeyInjected, digestOf(cfg))}, opts...)...)
}

// newEnv builds the lab and starts the gateway agent in the gateway namespace.
func newEnv(t *testing.T, cfg *config.ResolvedGateway, pods ...*corev1.Pod) *env {
	t.Helper()
	lab := nstest.NewLab(t)
	e := &env{t: t, lab: lab, cfg: cfg, exit: lab.AddPod(t, "exit", exitPod[addr.IPv4], exitPod[addr.IPv6]), netEc: map[addr.Family]*nstest.Echo{}}

	eth, err := e.exit.H.LinkByName("eth0")
	must(t, "exit eth0", err)
	gEth, err := lab.G.H.LinkByName("eth0")
	must(t, "gateway eth0", err)
	for _, f := range addr.Families {
		a, gw := netAddr[f], exitPod[f]
		must(t, "address of the internet", e.exit.H.AddrAdd(eth, &netlink.Addr{
			IPNet: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}, Flags: unix.IFA_F_NODAD}))
		dflt := &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		if f == addr.IPv6 {
			dflt = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
		}
		must(t, "default route of the gateway", lab.G.H.RouteAdd(&netlink.Route{LinkIndex: gEth.Attrs().Index, Dst: dflt, Gw: gw.AsSlice()}))
		e.netEc[f] = e.exit.StartEcho(t, a, echoPort)
	}
	lab.G.Do(t, func() {
		if _, err := sysctl.EnableForwarding("/"); err != nil {
			t.Fatalf("enable forwarding: %v", err)
		}
	})

	e.cs = fake.NewClientset(podObjects(pods)...)
	deps, err := SystemDepsAt(cfg, lab.G.Fd)
	if err != nil {
		t.Fatalf("system deps: %v", err)
	}
	e.tun = &countingTunnel{Driver: deps.Tunnel}
	deps.Tunnel = e.tun
	deps.Clientset = e.cs

	ctx, cancel := context.WithCancel(context.Background())
	e.stop = cancel
	e.done = make(chan error, 1)
	go func() {
		// The sockets of the agent belong to the namespace of this thread. The thread is
		// never unlocked, so it ends with the goroutine and is not reused.
		runtime.LockOSThread()
		if err := netns.Set(lab.G.Fd); err != nil {
			e.done <- err
			return
		}
		e.done <- RunWith(ctx, cfg, deps, Options{Debounce: 20 * time.Millisecond, Retry: 200 * time.Millisecond, Interval: 300 * time.Millisecond})
		deps.Close()
	}()
	t.Cleanup(func() { _ = e.shutdown() })
	return e
}

func (e *env) shutdown() error {
	e.stop()
	select {
	case err := <-e.done:
		e.done <- err
		return err
	case <-time.After(10 * time.Second):
		e.t.Error("the gateway did not stop")
		return nil
	}
}

func must(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func podObjects(pods []*corev1.Pod) []kruntime.Object {
	out := make([]kruntime.Object, len(pods))
	for i, p := range pods {
		out[i] = p
	}
	return out
}

// member is a client pod that has joined the tunnel.
type member struct {
	ns    *nstest.NS
	reply *api.HelloReply
	drv   tunnel.Driver
}

// tun returns the tunnel address of the member in family f.
func (m *member) tun(f addr.Family) netip.Addr {
	if f == addr.IPv6 {
		return m.reply.Pod.IPv6
	}
	return m.reply.Pod.IPv4
}

func (m *member) gateway(f addr.Family) netip.Addr {
	if f == addr.IPv6 {
		return m.reply.Gateway.IPv6
	}
	return m.reply.Gateway.IPv4
}

// join does what the client sidecar does: hello over the pod network, the tunnel
// from the reply, the default routes into it, and an echo through it.
func (e *env) join(ns *nstest.NS, pod netip.Addr) *member {
	t := e.t
	t.Helper()
	gwPod := netip.AddrPortFrom(nstest.GatewayPod4, api.ControlPort)
	var reply *api.HelloReply
	deadline := time.Now().Add(15 * time.Second)
	for {
		ns.Do(t, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			r, err := control.Hello(ctx, gwPod, "netns-test")
			if err == nil && r.Status == api.StatusOK {
				reply = r
			}
		})
		if reply != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no hello with status ok", ns.Name)
		}
		time.Sleep(50 * time.Millisecond)
	}
	must(t, "reply validation", reply.Validate())
	if reply.VXLANID != 0 && reply.Driver != tunnel.VXLAN {
		t.Errorf("a %s reply carries VXLANID %d", reply.Driver, reply.VXLANID)
	}

	tcfg := tunnel.Config{OuterFamily: reply.Outer, Families: reply.Families, VXLANID: tunnel.DefaultVXLANID}
	if reply.VXLANID != 0 {
		tcfg.VXLANID = reply.VXLANID
	}
	for _, p := range reply.Ports {
		switch {
		case reply.Driver == tunnel.FOU && p.Family == addr.IPv6:
			tcfg.FOUPortIPv6 = p.Number
		case reply.Driver == tunnel.FOU:
			tcfg.FOUPortIPv4 = p.Number
		case reply.Driver == tunnel.GUE:
			tcfg.GUEPort = p.Number
		case reply.Driver == tunnel.VXLAN:
			tcfg.VXLANPort = p.Number
		}
	}
	var drv tunnel.Driver
	var err error
	if reply.Driver == tunnel.VXLAN {
		drv, err = vxlan.New(ns.Fd)
	} else {
		drv, err = iptun.New(reply.Driver, ns.Fd)
	}
	must(t, "client driver", err)
	t.Cleanup(func() {
		if c, ok := drv.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	})
	self := tunnel.Peer{PodIP: pod, IPv4: reply.Pod.IPv4, IPv6: reply.Pod.IPv6}
	gw := tunnel.Peer{PodIP: nstest.GatewayPod4, IPv4: reply.Gateway.IPv4, IPv6: reply.Gateway.IPv6}
	must(t, "check", drv.Check(tcfg))
	must(t, "SetupClient", drv.SetupClient(tunnel.ClientConfig{Config: tcfg, Self: self, MTU: reply.MTU}, gw))

	r, err := route.NewAt(ns.Fd)
	must(t, "router", err)
	defer r.Close()
	var defs []route.TunnelDefault
	for _, f := range reply.Families {
		def := route.TunnelDefault{Dev: drv.(tunnel.ClientDeviceNamer).ClientDevice(f), Family: f}
		if reply.Driver == tunnel.VXLAN {
			def.Gw = gw.IPv4
			if f == addr.IPv6 {
				def.Gw = gw.IPv6
			}
		}
		defs = append(defs, def)
	}
	must(t, "default routes", r.SetTunnelDefaults(defs))

	m := &member{ns: ns, reply: reply, drv: drv}
	for _, f := range reply.Families {
		var echo *api.EchoReply
		var err error
		ns.Do(t, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			echo, err = control.Echo(ctx, netip.AddrPortFrom(m.gateway(f), api.ControlPort), 1, control.WithLocalAddr(m.tun(f)))
		})
		if err != nil {
			t.Fatalf("%s: echo over the %s tunnel: %v", ns.Name, f, err)
		}
		if echo.InstanceID == "" || echo.ParamsDigest != reply.ParamsDigest {
			t.Errorf("%s: echo %+v does not match the hello reply %s", ns.Name, echo, reply.ParamsDigest)
		}
	}
	return m
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// settle gives a packet that the gateway drops time to show up.
func settle() { time.Sleep(400 * time.Millisecond) }

// Every driver: the client joins by hello, the tunnel carries a packet through the
// gateway to the exit, and a packet with a source other than the tunnel address of
// the pod is dropped.
func TestGatewayTunnelToExit(t *testing.T) {
	for _, driver := range []string{tunnel.FOU, tunnel.GUE, tunnel.IPIP, tunnel.VXLAN} {
		t.Run(driver, func(t *testing.T) {
			cfg := directConfig(t, driver)
			e := newEnv(t, cfg, pod(t, cfg, "client", nstest.ClientPod4))
			m := e.join(e.lab.C, nstest.ClientPod4)
			if m.reply.Driver != driver {
				t.Fatalf("driver %s, want %s", m.reply.Driver, driver)
			}
			if len(m.reply.Families) != 2 {
				t.Fatalf("families %v", m.reply.Families)
			}
			for _, f := range m.reply.Families {
				t.Run(f.String(), func(t *testing.T) {
					other, err := cfg.Addr.Pod(nstest.ForeignPod4, f)
					must(t, "tunnel address of another pod", err)
					e.lab.C.Do(t, func() {
						lo, err := netlink.LinkByName("lo")
						must(t, "lo", err)
						must(t, "lo up", netlink.LinkSetUp(lo))
						must(t, "spoofed source", netlink.AddrAdd(lo, &netlink.Addr{
							IPNet: &net.IPNet{IP: other.AsSlice(), Mask: net.CIDRMask(other.BitLen(), other.BitLen())}, Flags: unix.IFA_F_NODAD}))
					})
					const spoof = "spoofspoofspoof!"
					e.lab.C.SendUDP(t, other, netAddr[f], echoPort, []byte(spoof))
					must(t, "probe through the tunnel", e.lab.C.Probe(t, m.tun(f), netAddr[f], echoPort, 1000))
					settle()
					if n := e.netEc[f].Count(strings.Repeat("p", 16)); n == 0 {
						t.Error("the packet did not reach the exit")
					}
					if n := e.netEc[f].Count(spoof); n != 0 {
						t.Errorf("%d packets with a spoofed source reached the exit", n)
					}
				})
			}
		})
	}
}

// Peer traffic follows the peers annotation: client may reach other, not the other
// way round.
func TestGatewayPeerTraffic(t *testing.T) {
	for _, driver := range []string{tunnel.FOU, tunnel.VXLAN} {
		t.Run(driver, func(t *testing.T) {
			cfg := directConfig(t, driver)
			e := newEnv(t, cfg,
				pod(t, cfg, "client", nstest.ClientPod4, withAnn(annot.KeyPeers, "none")),
				pod(t, cfg, "other", nstest.ForeignPod4, withAnn(annot.KeyPeers, "vpn/client")),
			)
			c := e.join(e.lab.C, nstest.ClientPod4)
			x := e.join(e.lab.X, nstest.ForeignPod4)
			for _, f := range c.reply.Families {
				t.Run(f.String(), func(t *testing.T) {
					cEcho := e.lab.C.StartEcho(t, c.tun(f), echoPort)
					xEcho := e.lab.X.StartEcho(t, x.tun(f), echoPort)

					const denied = "deniedpeertraff!"
					e.lab.X.SendUDP(t, x.tun(f), c.tun(f), echoPort, []byte(denied))
					must(t, "allowed pair", e.lab.C.Probe(t, c.tun(f), x.tun(f), echoPort, 400))
					settle()
					if xEcho.Count(strings.Repeat("p", 16)) == 0 {
						t.Error("the allowed pair did not arrive")
					}
					if n := cEcho.Count(denied); n != 0 {
						t.Errorf("%d packets of the disallowed pair arrived", n)
					}
				})
			}
		})
	}
}

// A pass that finds the kernel state as wanted changes nothing, a deleted pod loses
// its peer, and stopping the agent keeps the peers and the nft table.
func TestGatewayReconcileIsStable(t *testing.T) {
	cfg := directConfig(t, tunnel.FOU)
	e := newEnv(t, cfg, pod(t, cfg, "client", nstest.ClientPod4), pod(t, cfg, "other", nstest.ForeignPod4))
	e.join(e.lab.C, nstest.ClientPod4)
	e.join(e.lab.X, nstest.ForeignPod4)

	time.Sleep(1500 * time.Millisecond) // several periodic passes
	if s, a, r := e.tun.counts(); s != 1 || a != 2 || r != 0 {
		t.Errorf("setups %d, adds %d, removes %d, want 1, 2, 0: a pass changed what was in place", s, a, r)
	}

	must(t, "delete pod", e.cs.CoreV1().Pods("vpn").Delete(context.Background(), "other", metav1.DeleteOptions{}))
	eventually(t, "peer of the deleted pod removed", func() bool {
		_, _, r := e.tun.counts()
		return r == 1
	})
	peers, err := e.tun.Peers()
	must(t, "peers", err)
	if len(peers) != 1 || peers[0].PodIP != nstest.ClientPod4 {
		t.Errorf("peers %+v", peers)
	}

	if err := e.shutdown(); err != nil {
		t.Errorf("RunWith: %v", err)
	}
	// The agent closed its handles, so a new driver reads the kernel state.
	after, err := iptun.New(tunnel.FOU, e.lab.G.Fd)
	must(t, "driver", err)
	defer func() { _ = after.Close() }()
	if peers, err := after.Peers(); err != nil || len(peers) != 1 {
		t.Errorf("peers after stop: %+v, %v", peers, err)
	}
	conn, err := nftables.New(nftables.WithNetNSFd(int(e.lab.G.Fd)))
	must(t, "nft", err)
	defer func() { _ = conn.CloseLasting() }()
	tables, err := conn.ListTables()
	must(t, "list tables", err)
	found := false
	for _, tb := range tables {
		found = found || (tb.Name == nft.GatewayTable && tb.Family == nftables.TableFamilyINet)
	}
	if !found {
		t.Error("the nft table is gone after the stop, pods would leak")
	}
}
