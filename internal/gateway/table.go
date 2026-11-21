// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"

	corev1 "k8s.io/api/core/v1"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/inject"
)

// Peer is a routed pod that gets a tunnel.
type Peer struct {
	Pod *corev1.Pod
	// Key is "namespace/name".
	Key   string
	PodIP netip.Addr
	// IPv4 and IPv6 are the tunnel addresses, zero for a family the pod does not
	// route or the gateway does not carry.
	IPv4, IPv6 netip.Addr
	Ann        annot.Annotations
}

// Addr returns the tunnel address of family f.
func (p *Peer) Addr(f addr.Family) netip.Addr {
	if f == addr.IPv6 {
		return p.IPv6
	}
	return p.IPv4
}

// Families returns the inner families the peer has an address for, IPv4 first.
func (p *Peer) Families() []addr.Family {
	var out []addr.Family
	for _, f := range addr.Families {
		if p.Addr(f).IsValid() {
			out = append(out, f)
		}
	}
	return out
}

// Rejected is a pod that has no peer because another pod keeps its address.
type Rejected struct {
	Pod     *corev1.Pod
	Key     string
	Message string
}

// Problem is a finding about one pod that the pod author should see as an event.
type Problem struct {
	Pod *corev1.Pod
	// Reason is the CamelCase event reason, a stable key of the finding.
	Reason  string
	Message string
}

// Table is the peer table, derived from the pods alone.
type Table struct {
	// Peers are sorted by Key.
	Peers []*Peer
	// Rejected maps the pod IP of a pod that lost an address to the finding.
	Rejected map[netip.Addr]Rejected
	// PodIPs are the pod IPs of every live pod of the routed namespaces, the sources
	// that may reach the control port. Sorted.
	PodIPs []netip.Addr

	byPodIP  map[netip.Addr]*Peer
	byTunnel map[netip.Addr]*Peer
}

// PeerByPodIP returns the peer with pod IP ip.
func (t *Table) PeerByPodIP(ip netip.Addr) (*Peer, bool) {
	p, ok := t.byPodIP[ip]
	return p, ok
}

// PeerByTunnel returns the peer that owns the tunnel address a.
func (t *Table) PeerByTunnel(a netip.Addr) (*Peer, bool) {
	p, ok := t.byTunnel[a]
	return p, ok
}

func podKey(p *corev1.Pod) string { return p.Namespace + "/" + p.Name }

// routable reports whether the pod can have a working network: it runs on its own
// network namespace and has not reached a terminal phase. A terminating pod stays
// routable, since its containers may run through the grace period and its
// sidecar must keep its tunnel until the pod object is gone or terminal. Once the
// sidecar of a terminating pod has stopped, the pod IP may be released to a new
// pod, so the pod no longer owns a peer (see ownsPeer).
func routable(p *corev1.Pod) bool {
	return !p.Spec.HostNetwork &&
		p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed
}

// live is routable and not on its way out.
func live(p *corev1.Pod) bool { return routable(p) && p.DeletionTimestamp == nil }

// sidecarRunning reports whether the podexit client of the pod is running.
func sidecarRunning(p *corev1.Pod) bool {
	for _, st := range p.Status.InitContainerStatuses {
		if st.Name == inject.ContainerName {
			return st.State.Running != nil
		}
	}
	return false
}

// ownsPeer reports whether a pod with the sidecar may still hold a peer. A
// terminating pod keeps it only while its client runs, since the kubelet clears
// the pod IPs and the CNI may hand the address to a new pod once the sandbox goes.
// A new pod that takes over the address must not meet the stale peer of the old
// one.
func ownsPeer(p *corev1.Pod) bool {
	return p.DeletionTimestamp == nil || sidecarRunning(p)
}

// podIP returns the pod IP of family outer.
func podIP(p *corev1.Pod, outer addr.Family) (netip.Addr, bool) {
	ips := make([]string, 0, len(p.Status.PodIPs)+1)
	for _, ip := range p.Status.PodIPs {
		ips = append(ips, ip.IP)
	}
	if len(ips) == 0 && p.Status.PodIP != "" {
		ips = append(ips, p.Status.PodIP)
	}
	for _, s := range ips {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if addr.FamilyOf(a) == outer {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// hasSidecar reports whether the pod carries the podexit client.
func hasSidecar(p *corev1.Pod) bool {
	for _, c := range p.Spec.InitContainers {
		if c.Name == inject.ContainerName {
			return true
		}
	}
	return false
}

// claim is one pod that wants a tunnel address.
type claim struct {
	peer *Peer
	cand addr.Candidate
	// dying is set for a terminating pod. It loses every collision against a pod
	// that is not, since its IP may already belong to a new pod.
	dying bool
	lost  string
}

// BuildTable derives the peer table from pods. It is a pure function of its
// arguments, so a rebuild from scratch gives the same table.
//
// A peer exists for every pod that is routable, has a pod IP of the outer family and
// carries the sidecar. Two pods that want the same tunnel address (or have the same
// pod IP) collide: the older keeps it and the other gets no peer at all, so it
// stays locked. The problems list what the pod authors should hear about.
func BuildTable(cfg addr.Config, outer addr.Family, pods []*corev1.Pod) (*Table, []Problem) {
	sorted := append([]*corev1.Pod(nil), pods...)
	sort.Slice(sorted, func(i, j int) bool { return podKey(sorted[i]) < podKey(sorted[j]) })

	t := &Table{
		Rejected: map[netip.Addr]Rejected{},
		byPodIP:  map[netip.Addr]*Peer{},
		byTunnel: map[netip.Addr]*Peer{},
	}
	var problems []Problem
	var claims []*claim
	for _, pod := range sorted {
		if !routable(pod) {
			continue
		}
		ip, ok := podIP(pod, outer)
		if !ok {
			continue
		}
		if !hasSidecar(pod) {
			t.PodIPs = append(t.PodIPs, ip)
			continue
		}
		if !ownsPeer(pod) {
			continue
		}
		t.PodIPs = append(t.PodIPs, ip)
		p, ps := newPeer(cfg, pod, ip)
		problems = append(problems, ps...)
		if p == nil {
			continue
		}
		claims = append(claims, &claim{peer: p, dying: pod.DeletionTimestamp != nil, cand: addr.Candidate{
			Key: p.Key, Created: pod.CreationTimestamp.Time, UID: string(pod.UID),
		}})
	}
	sort.Slice(t.PodIPs, func(i, j int) bool { return t.PodIPs[i].Less(t.PodIPs[j]) })

	problems = append(problems, resolveCollisions(claims)...)
	for _, c := range claims {
		if c.lost != "" {
			t.Rejected[c.peer.PodIP] = Rejected{Pod: c.peer.Pod, Key: c.peer.Key, Message: c.lost}
			continue
		}
		p := c.peer
		t.Peers = append(t.Peers, p)
		t.byPodIP[p.PodIP] = p
		for _, f := range p.Families() {
			t.byTunnel[p.Addr(f)] = p
		}
	}
	return t, problems
}

// newPeer derives the tunnel addresses of pod. It returns nil if the pod has none.
func newPeer(cfg addr.Config, pod *corev1.Pod, ip netip.Addr) (*Peer, []Problem) {
	var problems []Problem
	ann, err := annot.Parse(pod.Annotations, cfg)
	if err != nil {
		// Parse keeps the fields that are valid. A field that failed is zero, which is
		// the closed choice: no forwards, no peers.
		problems = append(problems, Problem{pod, "InvalidAnnotation", err.Error()})
	}
	if pr := distrust(&ann, pod); pr != nil {
		problems = append(problems, *pr)
	}
	p := &Peer{Pod: pod, Key: podKey(pod), PodIP: ip, Ann: ann}
	for _, f := range cfg.Active() {
		if !ann.Routes(f) {
			continue
		}
		a := ann.Static(f)
		if !a.IsValid() {
			if f == addr.IPv4 && ip.Is6() {
				// Without an IPv4 pod address the inner IPv4 comes from the annotation only.
				continue
			}
			var err error
			if a, err = cfg.Pod(ip, f); err != nil {
				problems = append(problems, Problem{pod, "NoTunnelAddress", fmt.Sprintf("no %s tunnel address: %v", f, err)})
				continue
			}
		}
		if f == addr.IPv4 {
			p.IPv4 = a
		} else {
			p.IPv6 = a
		}
	}
	if !p.IPv4.IsValid() && !p.IPv6.IsValid() {
		problems = append(problems, Problem{pod, "NoTunnelAddress", "the pod has no tunnel address in any family"})
		return nil, problems
	}
	return p, problems
}

// distrust drops the parts of ann that a pod author could use to take over an
// address or open the pod to peers: the static addresses and the peers. They only
// count while the annotations still hash to the stamp of the webhook, so an
// annotation changed after admission leaves the pod at its derived address with
// the default peer scope. It returns the finding, nil if nothing was dropped.
func distrust(ann *annot.Annotations, pod *corev1.Pod) *Problem {
	if !ann.IPv4.IsValid() && !ann.IPv6.IsValid() && ann.Peers.IsZero() {
		return nil
	}
	if ann.Admitted != "" && ann.Admitted == annot.Hash(pod.Annotations) {
		return nil
	}
	ann.IPv4, ann.IPv6, ann.Peers = netip.Addr{}, netip.Addr{}, annot.Peers{}
	return &Problem{pod, "AnnotationChanged", "the podexit annotations differ from the ones the webhook admitted (or carry no admission stamp), so the static addresses and the peers are ignored: recreate the pod to apply them"}
}

// resolveCollisions marks the claims that lose an address. A claim that loses
// anywhere loses completely and its other addresses are free again, so it repeats
// until no address is wanted twice.
func resolveCollisions(claims []*claim) []Problem {
	var problems []Problem
	for {
		holders := map[netip.Addr][]*claim{}
		for _, c := range claims {
			if c.lost != "" {
				continue
			}
			for _, a := range []netip.Addr{c.peer.PodIP, c.peer.IPv4, c.peer.IPv6} {
				if a.IsValid() {
					holders[a] = append(holders[a], c)
				}
			}
		}
		var contested []netip.Addr
		for a, hs := range holders {
			if len(hs) > 1 {
				contested = append(contested, a)
			}
		}
		if len(contested) == 0 {
			return problems
		}
		sort.Slice(contested, func(i, j int) bool { return contested[i].Less(contested[j]) })
		a := contested[0]
		pool := holders[a]
		if living := slices.DeleteFunc(slices.Clone(pool), func(c *claim) bool { return c.dying }); len(living) > 0 {
			pool = living
		}
		cands := make([]addr.Candidate, len(pool))
		for i, c := range pool {
			cands[i] = c.cand
		}
		winner := pool[addr.Winner(cands)]
		for _, c := range holders[a] {
			if c == winner {
				continue
			}
			c.lost = fmt.Sprintf("address %s is also used by the older pod %s, so this pod gets no tunnel", a, winner.peer.Key)
			if c.dying {
				// The pod is going away, a warning on it helps nobody.
				c.lost = fmt.Sprintf("address %s is used by the pod %s", a, winner.peer.Key)
				continue
			}
			problems = append(problems, Problem{c.peer.Pod, "AddressCollision", c.lost})
		}
	}
}
