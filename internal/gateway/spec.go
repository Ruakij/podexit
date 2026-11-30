// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/nft"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// serviceAccountOf returns the ServiceAccount a pod runs as.
func serviceAccountOf(p *Peer) string {
	if sa := p.Pod.Spec.ServiceAccountName; sa != "" {
		return sa
	}
	return "default"
}

// buildForwards turns the ports annotations into inbound forwards. A port needs a
// -forward-allow entry for the ServiceAccount of the pod, an annotation alone opens
// nothing. Two pods on one port: the older wins.
func buildForwards(peers []*Peer, allow []config.ForwardAllowEntry, vpn bool) ([]nft.Forward, []Problem) {
	var problems []Problem
	type key struct {
		proto  annot.Proto
		port   uint16
		family addr.Family
	}
	type want struct {
		peer *Peer
		cand addr.Candidate
	}
	wants := map[key][]want{}
	for _, p := range peers {
		if len(p.Ann.Ports) == 0 {
			continue
		}
		if !vpn {
			problems = append(problems, Problem{p.Pod, "PortsIgnored", "the ports annotation is ignored in direct mode, there is no public address to forward from"})
			continue
		}
		var granted []annot.Port
		for _, e := range allow {
			if e.Namespace == p.Pod.Namespace && e.ServiceAccount == serviceAccountOf(p) {
				granted = e.Ports
			}
		}
		for _, port := range p.Ann.Ports {
			if !port.Within(granted) {
				problems = append(problems, Problem{p.Pod, "PortNotGranted", fmt.Sprintf("port %s is not granted to ServiceAccount %s by -forward-allow", port, serviceAccountOf(p))})
				continue
			}
			for _, f := range port.Families() {
				if !p.Addr(f).IsValid() {
					continue
				}
				k := key{port.Proto, port.Number, f}
				wants[k] = append(wants[k], want{p, addr.Candidate{Key: p.Key, Created: p.Pod.CreationTimestamp.Time, UID: string(p.Pod.UID)}})
			}
		}
	}
	var out []nft.Forward
	for k, ws := range wants {
		cands := make([]addr.Candidate, len(ws))
		for i, w := range ws {
			cands[i] = w.cand
		}
		wi := addr.Winner(cands)
		for i, w := range ws {
			if i != wi {
				problems = append(problems, Problem{w.peer.Pod, "PortCollision", fmt.Sprintf("port %s/%d (%s) is already forwarded to the older pod %s", k.proto, k.port, k.family, ws[wi].peer.Key)})
			}
		}
		out = append(out, nft.Forward{Proto: string(k.proto), Port: k.port, Family: k.family, Target: ws[wi].peer.Addr(k.family)})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return cmp.Or(cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Family, b.Family)) < 0
	})
	return out, problems
}

// receiving is the scope or the entries by which a pod accepts peer traffic.
type receiving struct {
	scope   annot.Scope
	entries []annot.PeerEntry
}

// receivingOf resolves the peers annotation against the -peer-traffic scope.
func receivingOf(p *Peer, global annot.Scope) (receiving, []Problem) {
	pa := p.Ann.Peers
	switch {
	case pa.IsZero():
		return receiving{scope: global}, nil
	case pa.Scope != "":
		if pa.Scope.WiderThan(global) {
			return receiving{scope: global}, []Problem{{p.Pod, "PeersOutOfScope", fmt.Sprintf("peers %s is wider than -peer-traffic %s, so %s applies", pa.Scope, global, global)}}
		}
		return receiving{scope: pa.Scope}, nil
	}
	var out receiving
	var problems []Problem
	out.scope = annot.ScopeNone
	for _, e := range pa.Entries {
		if !entryInScope(e, p, global) {
			problems = append(problems, Problem{p.Pod, "PeersOutOfScope", fmt.Sprintf("peers entry %s is outside -peer-traffic %s and is ignored", e, global)})
			continue
		}
		out.entries = append(out.entries, e)
	}
	return out, problems
}

// entryInScope reports whether the entry e may name pods that reach receiver r under
// the gateway scope. The workload scope is finished per pod, in senderAllowed.
func entryInScope(e annot.PeerEntry, r *Peer, global annot.Scope) bool {
	switch global {
	case annot.ScopeCluster:
		return true
	case annot.ScopeNamespace, annot.ScopeWorkload:
		return e.Namespace == r.Pod.Namespace
	}
	return false
}

// senderAllowed reports whether pod s may reach r by an entry under the scope.
func senderAllowed(s, r *Peer, global annot.Scope) bool {
	if global == annot.ScopeWorkload {
		return annot.SameWorkload(s.Pod, r.Pod)
	}
	return true
}

// groupName names the group of p at scope, empty if p has none (a pod without a
// controller has no workload).
func groupName(p *Peer, scope annot.Scope) string {
	switch scope {
	case annot.ScopeWorkload:
		w, ok := annot.WorkloadOf(p.Pod)
		if !ok {
			return ""
		}
		return w.Namespace + "/" + w.Kind + "/" + w.Name
	case annot.ScopeNamespace:
		return p.Pod.Namespace
	case annot.ScopeCluster:
		return "cluster"
	}
	return ""
}

// buildPeerTraffic derives the groups and the pairs of peer traffic.
func buildPeerTraffic(peers []*Peer, global annot.Scope) (nft.PeerTraffic, []Problem) {
	var out nft.PeerTraffic
	var problems []Problem
	if len(peers) == 0 {
		return out, nil
	}
	recv := make(map[*Peer]receiving, len(peers))
	for _, p := range peers {
		r, ps := receivingOf(p, global)
		recv[p] = r
		problems = append(problems, ps...)
	}
	addrsOf := func(p *Peer) []netip.Addr {
		var as []netip.Addr
		for _, f := range p.Families() {
			as = append(as, p.Addr(f))
		}
		return as
	}

	for _, scope := range []annot.Scope{annot.ScopeWorkload, annot.ScopeNamespace, annot.ScopeCluster} {
		groups := map[string]*nft.PeerGroup{}
		for _, p := range peers {
			name := groupName(p, scope)
			if name == "" {
				continue
			}
			g := groups[name]
			if g == nil {
				g = &nft.PeerGroup{Scope: scope, Name: name}
				groups[name] = g
			}
			g.Members = append(g.Members, addrsOf(p)...)
			if recv[p].scope == scope {
				g.Receivers = append(g.Receivers, addrsOf(p)...)
			}
		}
		names := make([]string, 0, len(groups))
		for n, g := range groups {
			if len(g.Receivers) > 0 {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		for _, n := range names {
			g := groups[n]
			slices.SortFunc(g.Members, netip.Addr.Compare)
			slices.SortFunc(g.Receivers, netip.Addr.Compare)
			out.Groups = append(out.Groups, *g)
		}
	}

	for _, r := range peers {
		for _, e := range recv[r].entries {
			for _, s := range peers {
				if s == r || !e.Matches(s.Pod) || !senderAllowed(s, r, global) {
					continue
				}
				for _, f := range addr.Families {
					if from, to := s.Addr(f), r.Addr(f); from.IsValid() && to.IsValid() {
						out.Pairs = append(out.Pairs, nft.PeerPair{From: from, To: to})
					}
				}
			}
		}
	}
	slices.SortFunc(out.Pairs, func(a, b nft.PeerPair) int {
		return cmp.Or(a.From.Compare(b.From), a.To.Compare(b.To))
	})
	out.Pairs = slices.Compact(out.Pairs)
	return out, problems
}

// peerDevices names the gateway devices of a peer for the nft rules.
func peerDevices(namer tunnel.PeerDeviceNamer, driver string, p *Peer) (nft.Peer, error) {
	np := nft.Peer{PodIP: p.PodIP, IPv4: p.IPv4, IPv6: p.IPv6}
	if driver == tunnel.VXLAN {
		return np, nil
	}
	if namer == nil {
		return np, fmt.Errorf("tunnel driver %s cannot name the devices of a peer", driver)
	}
	np.Device4, np.Device6 = namer.PeerDevices(tunnel.Peer{PodIP: p.PodIP, IPv4: p.IPv4, IPv6: p.IPv6})
	return np, nil
}

// forwardState is what the log says about the port forwards of one pod.
type forwardState struct {
	pod, ports, families string
}

// forwardStates groups the forwards by pod. The key is the namespace, name and UID
// of the pod, so a recreated pod counts as a new one.
func forwardStates(peers []*Peer, forwards []nft.Forward) map[string]forwardState {
	byTarget := make(map[netip.Addr]*Peer, 2*len(peers))
	for _, p := range peers {
		for _, f := range p.Families() {
			byTarget[p.Addr(f)] = p
		}
	}
	type group struct {
		ports map[string]bool
		fams  map[addr.Family]bool
	}
	groups := map[*Peer]*group{}
	for _, fw := range forwards {
		p, ok := byTarget[fw.Target]
		if !ok {
			continue
		}
		g := groups[p]
		if g == nil {
			g = &group{ports: map[string]bool{}, fams: map[addr.Family]bool{}}
			groups[p] = g
		}
		g.ports[fmt.Sprintf("%s/%d", fw.Proto, fw.Port)] = true
		g.fams[fw.Family] = true
	}
	out := make(map[string]forwardState, len(groups))
	for p, g := range groups {
		ports := make([]string, 0, len(g.ports))
		for k := range g.ports {
			ports = append(ports, k)
		}
		sort.Strings(ports)
		var fams []string
		for _, f := range addr.Families {
			if g.fams[f] {
				fams = append(fams, f.String())
			}
		}
		out[podKey(p.Pod)+"/"+string(p.Pod.UID)] = forwardState{
			pod: podKey(p.Pod), ports: strings.Join(ports, ","), families: strings.Join(fams, ","),
		}
	}
	return out
}
