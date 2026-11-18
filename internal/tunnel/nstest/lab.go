// SPDX-License-Identifier: GPL-3.0-only

//go:build netnstest

package nstest

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Addresses of the pods in the laboratory, on one L2 segment.
var (
	GatewayPod4 = netip.MustParseAddr("10.199.0.1")
	ClientPod4  = netip.MustParseAddr("10.199.0.2")
	ForeignPod4 = netip.MustParseAddr("10.199.0.3")
	GatewayPod6 = netip.MustParseAddr("fd99::1")
	ClientPod6  = netip.MustParseAddr("fd99::2")
	ForeignPod6 = netip.MustParseAddr("fd99::3")
)

// LinkMTU is the MTU of the links between the pods.
const LinkMTU = 1500

// NS is a throwaway network namespace.
type NS struct {
	Name string
	Fd   netns.NsHandle
	// H is a netlink handle in the namespace with the route and generic families.
	H *netlink.Handle
}

// NewNS creates a namespace that goes away with the test.
func NewNS(t testing.TB, name string) *NS {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatalf("get current netns: %v", err)
	}
	defer orig.Close()
	fd, err := netns.New()
	if err != nil {
		t.Fatalf("create netns %s (root and CAP_SYS_ADMIN needed): %v", name, err)
	}
	if err := netns.Set(orig); err != nil {
		// The thread stays in the new namespace and must not be reused.
		panic(fmt.Sprintf("return to the test netns: %v", err))
	}
	h, err := netlink.NewHandleAt(fd, unix.NETLINK_ROUTE, unix.NETLINK_GENERIC)
	if err != nil {
		fd.Close()
		t.Fatalf("open netlink in %s: %v", name, err)
	}
	t.Cleanup(func() {
		h.Close()
		fd.Close()
	})
	return &NS{Name: name, Fd: fd, H: h}
}

// Do runs fn on a thread that is in the namespace, so sockets made by fn belong
// to it.
func (n *NS) Do(t testing.TB, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatalf("get current netns: %v", err)
	}
	defer orig.Close()
	if err := netns.Set(n.Fd); err != nil {
		t.Fatalf("enter netns %s: %v", n.Name, err)
	}
	defer func() {
		if err := netns.Set(orig); err != nil {
			panic(fmt.Sprintf("leave netns %s: %v", n.Name, err))
		}
	}()
	fn()
}

// Lab is a gateway, a client and a foreign pod on one bridge.
type Lab struct {
	G, C, X *NS
	sw      *NS
}

// NewLab builds the namespaces. Every pod has eth0 with an IPv4 and an IPv6
// address, a /24 and a /64 on the shared segment.
func NewLab(t testing.TB) *Lab {
	t.Helper()
	l := &Lab{
		sw: NewNS(t, "sw"),
		G:  NewNS(t, "gateway"),
		C:  NewNS(t, "client"),
		X:  NewNS(t, "foreign"),
	}
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", MTU: LinkMTU}}
	must(t, "add bridge", l.sw.H.LinkAdd(br))
	must(t, "bridge up", l.sw.H.LinkSetUp(br))
	pods := []struct {
		ns     *NS
		v4, v6 netip.Addr
	}{{l.G, GatewayPod4, GatewayPod6}, {l.C, ClientPod4, ClientPod6}, {l.X, ForeignPod4, ForeignPod6}}
	for _, p := range pods {
		l.attach(t, p.ns, p.v4, p.v6)
	}
	return l
}

// AddPod adds a pod with the addresses v4 and v6 to the segment.
func (l *Lab) AddPod(t testing.TB, name string, v4, v6 netip.Addr) *NS {
	t.Helper()
	n := NewNS(t, name)
	l.attach(t, n, v4, v6)
	return n
}

// attach connects n to the bridge with eth0 and the addresses v4 and v6.
func (l *Lab) attach(t testing.TB, n *NS, v4, v6 netip.Addr) {
	t.Helper()
	br, err := l.sw.H.LinkByName("br0")
	must(t, "find bridge", err)
	peer := "p-" + n.Name
	veth := &netlink.Veth{
		LinkAttrs:     netlink.LinkAttrs{Name: "eth0", MTU: LinkMTU},
		PeerName:      peer,
		PeerNamespace: netlink.NsFd(int(l.sw.Fd)),
	}
	must(t, "add veth", n.H.LinkAdd(veth))
	port, err := l.sw.H.LinkByName(peer)
	must(t, "find bridge port", err)
	must(t, "enslave port", l.sw.H.LinkSetMaster(port, br))
	must(t, "port up", l.sw.H.LinkSetUp(port))
	eth, err := n.H.LinkByName("eth0")
	must(t, "find eth0", err)
	must(t, "eth0 up", n.H.LinkSetUp(eth))
	must(t, "add IPv4", n.H.AddrAdd(eth, &netlink.Addr{IPNet: &net.IPNet{IP: v4.AsSlice(), Mask: net.CIDRMask(24, 32)}}))
	must(t, "add IPv6", n.H.AddrAdd(eth, &netlink.Addr{IPNet: &net.IPNet{IP: v6.AsSlice(), Mask: net.CIDRMask(64, 128)}, Flags: unix.IFA_F_NODAD}))
}

// Pod returns the pod IP of n, IPv4 if v4 is set.
func (l *Lab) Pod(n *NS, v4 bool) netip.Addr {
	var a [2]netip.Addr
	switch n {
	case l.G:
		a = [2]netip.Addr{GatewayPod6, GatewayPod4}
	case l.C:
		a = [2]netip.Addr{ClientPod6, ClientPod4}
	default:
		a = [2]netip.Addr{ForeignPod6, ForeignPod4}
	}
	if v4 {
		return a[1]
	}
	return a[0]
}

func must(t testing.TB, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}
