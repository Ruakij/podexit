// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"

	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/api"
	"github.com/Ruakij/podexit/internal/control"
)

// snapshot is what the control server answers from. It is immutable: the
// reconcile builds a new one and swaps the pointer, so the read loop never locks.
type snapshot struct {
	instance, version string
	// nonceKey keys the nonce of every peer.
	nonceKey []byte
	driver   string
	outer    addr.Family
	ports    []api.Port
	mtu      int
	// vxlanID is the VNI of the vxlan driver, zero for the other drivers.
	vxlanID uint32
	// gateway are the gateway tunnel addresses of the carried families.
	gateway api.Addrs
	dns     []netip.Addr
	// avail are the inner families the gateway offers right now, ascending.
	avail []addr.Family

	byPodIP  map[netip.Addr]*peerView
	byTunnel map[netip.Addr]*peerView
	rejected map[netip.Addr]Rejected
}

// peerView is a peer with the digest of its tunnel parameters.
type peerView struct {
	peer   *Peer
	digest string
	// nonce is what the hello reply hands to the pod and every echo reply repeats.
	nonce string
}

// newSnapshot indexes the peers that have a tunnel.
func newSnapshot(base snapshot, peers []*Peer, rejected map[netip.Addr]Rejected) *snapshot {
	s := base
	s.byPodIP = make(map[netip.Addr]*peerView, len(peers))
	s.byTunnel = make(map[netip.Addr]*peerView, 2*len(peers))
	s.rejected = rejected
	for _, p := range peers {
		v := &peerView{peer: p, digest: paramsDigest(&s, p), nonce: peerNonce(s.nonceKey, p)}
		s.byPodIP[p.PodIP] = v
		for _, f := range p.Families() {
			s.byTunnel[p.Addr(f)] = v
		}
	}
	return &s
}

// paramsDigest hashes everything the client builds its tunnel from. It leaves out
// the available families, which the echo reports on its own, so a withdrawn family
// does not make every client rebuild.
func paramsDigest(s *snapshot, p *Peer) string {
	h := sha256.New()
	fmt.Fprintf(h, "driver=%s outer=%s mtu=%d\n", s.driver, s.outer, s.mtu)
	fmt.Fprintf(h, "vni=%d\n", s.vxlanID)
	fmt.Fprintf(h, "pod=%s %s gw=%s %s\n", p.IPv4, p.IPv6, s.gateway.IPv4, s.gateway.IPv6)
	for _, port := range s.ports {
		fmt.Fprintf(h, "port=%s/%d/%d\n", port.Proto, port.Number, port.Family)
	}
	for _, d := range s.dns {
		fmt.Fprintf(h, "dns=%s\n", d)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// peerNonce derives the nonce of a peer from the key of this gateway process, the
// pod IP and the tunnel addresses. It is the same on every call, so hello and echo
// need no table of nonces, and differs per peer and per gateway start. Only the pod
// learns it, from the hello reply over eth0.
func peerNonce(key []byte, p *Peer) string {
	m := hmac.New(sha256.New, key)
	for _, a := range []netip.Addr{p.PodIP, p.IPv4, p.IPv6} {
		b := a.As16()
		m.Write(b[:])
	}
	return hex.EncodeToString(m.Sum(nil)[:api.NonceBytes])
}

// families returns the families of p that the gateway offers now.
func (s *snapshot) families(p *Peer) []addr.Family {
	out := []addr.Family{}
	for _, f := range s.avail {
		if p.Addr(f).IsValid() {
			out = append(out, f)
		}
	}
	return out
}

// handler answers the control protocol from the current snapshot.
type handler struct {
	snap atomic.Pointer[snapshot]
	// instance and version answer before the first snapshot exists.
	instance, version string
}

var _ control.Handler = (*handler)(nil)

func (h *handler) notOK(status api.Status, msg string) *api.HelloReply {
	return &api.HelloReply{Status: status, Message: msg, GatewayVersion: h.version, InstanceID: h.instance}
}

// HandleHello implements control.Handler. The pod is identified by the source IP,
// which the pod network guarantees. Hello changes nothing.
func (h *handler) HandleHello(src netip.Addr, req *api.Hello) *api.HelloReply {
	s := h.snap.Load()
	if s == nil {
		return h.notOK(api.StatusUnknown, "the gateway is starting")
	}
	if v, ok := s.byPodIP[src]; ok {
		fams := s.families(v.peer)
		if len(fams) == 0 {
			return h.notOK(api.StatusUnknown, "no tunnel family of this pod is available")
		}
		klog.V(3).InfoS("hello", "pod", klog.KObj(v.peer.Pod), "clientVersion", req.ClientVersion)
		return &api.HelloReply{
			Status:         api.StatusOK,
			Pod:            api.Addrs{IPv4: v.peer.IPv4, IPv6: v.peer.IPv6},
			Gateway:        s.gateway,
			Driver:         s.driver,
			Ports:          slices.Clone(s.ports),
			Outer:          s.outer,
			Families:       fams,
			MTU:            s.mtu,
			VXLANID:        s.vxlanID,
			DNS:            slices.Clone(s.dns),
			GatewayVersion: s.version,
			InstanceID:     s.instance,
			ParamsDigest:   v.digest,
			Nonce:          v.nonce,
		}
	}
	if r, ok := s.rejected[src]; ok {
		return h.notOK(api.StatusCollision, r.Message)
	}
	return h.notOK(api.StatusUnknown, "no routed pod has this IP")
}

// HandleEcho implements control.Handler. An echo counts only from a tunnel
// address, so it proves the tunnel and not the pod network.
func (h *handler) HandleEcho(src netip.Addr, _ *api.Echo) *api.EchoReply {
	s := h.snap.Load()
	if s == nil {
		return nil
	}
	v, ok := s.byTunnel[src]
	if !ok {
		return nil
	}
	return &api.EchoReply{InstanceID: s.instance, ParamsDigest: v.digest, Nonce: v.nonce, Families: s.families(v.peer)}
}
