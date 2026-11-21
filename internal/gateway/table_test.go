// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
)

func keys(t *Table) []string {
	var out []string
	for _, p := range t.Peers {
		out = append(out, p.Key)
	}
	return out
}

func reasons(ps []Problem, pod string) []string {
	var out []string
	for _, p := range ps {
		if podKey(p.Pod) == pod {
			out = append(out, p.Reason)
		}
	}
	return out
}

func TestBuildTableSelectsPeers(t *testing.T) {
	cfg := testConfig(t)
	now := metav1.Now()
	hostNet := func(p *corev1.Pod) { p.Spec.HostNetwork = true }
	done := func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded }
	dying := func(p *corev1.Pod) { p.DeletionTimestamp = &now }
	pending := func(p *corev1.Pod) { p.Status.PodIP, p.Status.PodIPs = "", nil }
	v6 := func(p *corev1.Pod) { p.Status.PodIP, p.Status.PodIPs = "fd42::5", []corev1.PodIP{{IP: "fd42::5"}} }
	tbl, problems := BuildTable(cfg.Addr, addr.IPv4, []*corev1.Pod{
		mkPod("z-ok", "10.42.1.5", 0),
		mkPod("a-ok", "10.42.1.6", 1),
		mkPod("host", "10.42.1.7", 2, hostNet),
		mkPod("done", "10.42.1.8", 3, done),
		mkPod("dying", "10.42.1.9", 4, dying),
		mkPod("pending", "", 5, pending),
		mkPod("v6only", "", 6, v6),
		mkPod("bare", "10.42.1.10", 7, noSidecar),
	})
	if got := keys(tbl); !reflect.DeepEqual(got, []string{"vpn/a-ok", "vpn/dying", "vpn/z-ok"}) {
		t.Errorf("peers %v", got)
	}
	// The sources of the control port are every pod with a network and an IP of the
	// outer family, a terminating one included.
	want := []netip.Addr{netip.MustParseAddr("10.42.1.5"), netip.MustParseAddr("10.42.1.6"), netip.MustParseAddr("10.42.1.9"), netip.MustParseAddr("10.42.1.10")}
	if !reflect.DeepEqual(tbl.PodIPs, want) {
		t.Errorf("pod IPs %v, want %v", tbl.PodIPs, want)
	}
	if len(problems) != 0 {
		t.Errorf("problems %+v", problems)
	}
	p, ok := tbl.PeerByPodIP(netip.MustParseAddr("10.42.1.6"))
	if !ok || p.Key != "vpn/a-ok" {
		t.Errorf("PeerByPodIP = %v %v", p, ok)
	}
	if q, ok := tbl.PeerByTunnel(p.IPv6); !ok || q != p {
		t.Errorf("PeerByTunnel = %v %v", q, ok)
	}
}

func TestBuildTableCollisionOldestWins(t *testing.T) {
	cfg := testConfig(t)
	first, last, _ := cfg.Addr.StaticRange(addr.IPv4)
	now := metav1.Now()
	tests := []struct {
		name       string
		pods       []*corev1.Pod
		peers      []string
		rejected   map[string]string
		problemFor string
	}{
		{
			name: "static address, the older pod keeps it",
			pods: []*corev1.Pod{
				mkPod("young", "10.42.1.5", 5, withAnn(annot.KeyIPv4, first.String())),
				mkPod("old", "10.42.1.6", 1, withAnn(annot.KeyIPv4, first.String())),
			},
			peers:      []string{"vpn/old"},
			rejected:   map[string]string{"10.42.1.5": "vpn/young"},
			problemFor: "vpn/young",
		},
		{
			name: "equal age, the UID decides",
			pods: []*corev1.Pod{
				mkPod("b", "10.42.1.5", 1, withAnn(annot.KeyIPv4, last.String())),
				mkPod("a", "10.42.1.6", 1, withAnn(annot.KeyIPv4, last.String())),
			},
			peers:      []string{"vpn/a"},
			rejected:   map[string]string{"10.42.1.5": "vpn/b"},
			problemFor: "vpn/b",
		},
		{
			name: "a static address that is the tunnel address of another pod",
			pods: []*corev1.Pod{
				mkPod("static", "10.42.1.5", 5, withAnn(annot.KeyIPv4, first.String())),
				mkPod("normal", "10.42.1.6", 1),
			},
			peers: []string{"vpn/normal", "vpn/static"},
		},
		{
			name: "the same pod IP twice",
			pods: []*corev1.Pod{
				mkPod("new", "10.42.1.5", 5),
				mkPod("old", "10.42.1.5", 1),
			},
			peers:      []string{"vpn/old"},
			rejected:   map[string]string{"10.42.1.5": "vpn/new"},
			problemFor: "vpn/new",
		},
		{
			name: "a terminating pod with a stopped sidecar has no peer, so its address goes to the new pod",
			pods: []*corev1.Pod{
				mkPod("dying", "10.42.1.5", 1, func(p *corev1.Pod) { p.DeletionTimestamp = &now }, sidecarStopped),
				mkPod("new", "10.42.1.5", 5),
			},
			peers: []string{"vpn/new"},
		},
		{
			name: "a terminating pod without a sidecar status has no peer",
			pods: []*corev1.Pod{
				mkPod("dying", "10.42.1.5", 1, func(p *corev1.Pod) { p.DeletionTimestamp = &now; p.Status.InitContainerStatuses = nil }),
			},
			peers: nil,
		},
		{
			name: "a terminating pod whose IPs are cleared has no peer",
			pods: []*corev1.Pod{
				mkPod("dying", "10.42.1.5", 1, func(p *corev1.Pod) { p.DeletionTimestamp = &now; p.Status.PodIP, p.Status.PodIPs = "", nil }),
			},
			peers: nil,
		},
		{
			name: "a live pod with a stopped sidecar keeps its peer, since the client restarts",
			pods: []*corev1.Pod{
				mkPod("live", "10.42.1.5", 1, sidecarStopped),
			},
			peers: []string{"vpn/live"},
		},
		{
			name: "a terminating pod loses its address to a new pod without a warning",
			pods: []*corev1.Pod{
				mkPod("dying", "10.42.1.5", 1, func(p *corev1.Pod) { p.DeletionTimestamp = &now }),
				mkPod("new", "10.42.1.5", 5),
			},
			peers:    []string{"vpn/new"},
			rejected: map[string]string{"10.42.1.5": "vpn/dying"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tbl, problems := BuildTable(cfg.Addr, addr.IPv4, tt.pods)
			if got := keys(tbl); !reflect.DeepEqual(got, tt.peers) {
				t.Errorf("peers %v, want %v", got, tt.peers)
			}
			got := map[string]string{}
			for ip, r := range tbl.Rejected {
				got[ip.String()] = r.Key
				if r.Message == "" {
					t.Errorf("rejected %s has no message", ip)
				}
			}
			if len(got) != len(tt.rejected) || (len(got) > 0 && !reflect.DeepEqual(got, tt.rejected)) {
				t.Errorf("rejected %v, want %v", got, tt.rejected)
			}
			if tt.problemFor != "" && !slices.Contains(reasons(problems, tt.problemFor), "AddressCollision") {
				t.Errorf("no collision finding for %s: %+v", tt.problemFor, problems)
			}
		})
	}
}

func TestBuildTableIsAFunctionOfThePods(t *testing.T) {
	cfg := testConfig(t)
	first, _, _ := cfg.Addr.StaticRange(addr.IPv4)
	pods := []*corev1.Pod{
		mkPod("c", "10.42.1.7", 3, withAnn(annot.KeyIPv4, first.String())),
		mkPod("a", "10.42.1.5", 1, withAnn(annot.KeyIPv4, first.String())),
		mkPod("b", "10.42.1.6", 2),
	}
	want, _ := BuildTable(cfg.Addr, addr.IPv4, pods)
	slices.Reverse(pods)
	got, _ := BuildTable(cfg.Addr, addr.IPv4, pods)
	if !reflect.DeepEqual(keys(want), keys(got)) || !reflect.DeepEqual(want.Rejected, got.Rejected) {
		t.Errorf("the order of the pods changes the table: %v %v", keys(want), keys(got))
	}
}

func TestBuildTableFamiliesAndStaticAddresses(t *testing.T) {
	cfg := testConfig(t)
	first, _, _ := cfg.Addr.StaticRange(addr.IPv4)
	tbl, problems := BuildTable(cfg.Addr, addr.IPv4, []*corev1.Pod{
		mkPod("v4only", "10.42.1.5", 0, withAnn(annot.KeyFamilies, "ipv4")),
		mkPod("static", "10.42.1.6", 1, withAnn(annot.KeyIPv4, first.String())),
		mkPod("badstatic", "10.42.1.7", 2, withAnn(annot.KeyIPv4, "192.0.2.1")),
	})
	byKey := map[string]*Peer{}
	for _, p := range tbl.Peers {
		byKey[p.Key] = p
	}
	if p := byKey["vpn/v4only"]; p == nil || p.IPv6.IsValid() || !p.IPv4.IsValid() {
		t.Errorf("v4only: %+v", p)
	}
	if p := byKey["vpn/static"]; p == nil || p.IPv4 != first || !p.IPv6.IsValid() {
		t.Errorf("static: %+v", p)
	}
	if got := reasons(problems, "vpn/badstatic"); !slices.Contains(got, "InvalidAnnotation") {
		t.Errorf("problems of badstatic: %v", got)
	}
	if p := byKey["vpn/badstatic"]; p == nil {
		t.Error("an invalid annotation removes the pod from the tunnel")
	}
}

// An annotation that changed after admission, or a pod without the stamp, loses
// its static address and its peers. The pod keeps a tunnel at the derived address.
func TestAnnotationsChangedAfterAdmissionAreIgnored(t *testing.T) {
	cfg := testConfig(t, "-peer-traffic=namespace")
	first, _, _ := cfg.Addr.StaticRange(addr.IPv4)
	changed := mkPod("changed", "10.42.1.5", 0, withAnn(annot.KeyIPv4, first.String()), withAnn(annot.KeyPeers, "workload"))
	changed.Annotations[annot.KeyPeers] = "cluster"
	unstamped := mkPod("unstamped", "10.42.1.6", 1, withAnn(annot.KeyIPv4, first.String()))
	delete(unstamped.Annotations, annot.KeyAdmitted)
	late := mkPod("late", "10.42.1.7", 2)
	late.Annotations[annot.KeyIPv4] = first.String()
	plain := mkPod("plain", "10.42.1.8", 3)
	delete(plain.Annotations, annot.KeyAdmitted)
	intact := mkPod("intact", "10.42.1.9", 4, withAnn(annot.KeyIPv4, first.String()))
	// Only the stamp of intact matches, so it is the one that keeps the static address.
	tbl, problems := BuildTable(cfg.Addr, addr.IPv4, []*corev1.Pod{changed, unstamped, late, plain, intact})
	byKey := map[string]*Peer{}
	for _, p := range tbl.Peers {
		byKey[p.Key] = p
	}
	if p := byKey["vpn/intact"]; p == nil || p.IPv4 != first {
		t.Errorf("intact: %+v", p)
	}
	for _, name := range []string{"changed", "unstamped", "late"} {
		p := byKey["vpn/"+name]
		if p == nil || p.IPv4 == first || !p.Ann.Peers.IsZero() || p.Ann.IPv4.IsValid() {
			t.Errorf("%s keeps what was not admitted: %+v", name, p)
		}
		if got := reasons(problems, "vpn/"+name); !reflect.DeepEqual(got, []string{"AnnotationChanged"}) {
			t.Errorf("problems of %s: %v", name, got)
		}
	}
	if got := reasons(problems, "vpn/plain"); len(got) != 0 {
		t.Errorf("a pod without annotations needs no finding: %v", got)
	}
	if p := byKey["vpn/plain"]; p == nil {
		t.Error("a pod without a stamp and annotations has no peer")
	}
}

func TestPeerGroupsByScope(t *testing.T) {
	cfg := testConfig(t, "-peer-traffic=workload")
	rs := func(name string) podOpt { return withController("ReplicaSet", name) }
	hash := func(p *corev1.Pod) { p.Labels = map[string]string{"pod-template-hash": "7d9f"} }
	pods := []*corev1.Pod{
		mkPod("sonarr-7d9f-a", "10.42.1.5", 0, rs("sonarr-7d9f"), hash),
		mkPod("sonarr-7d9f-b", "10.42.1.6", 1, rs("sonarr-7d9f"), hash),
		mkPod("radarr-7d9f-a", "10.42.1.7", 2, rs("radarr-7d9f"), hash),
		mkPod("bare", "10.42.1.8", 3),
	}
	tbl, _ := BuildTable(cfg.Addr, addr.IPv4, pods)
	pt, problems := buildPeerTraffic(tbl.Peers, cfg.PeerTraffic)
	if len(problems) != 0 {
		t.Errorf("problems %+v", problems)
	}
	var names []string
	for _, g := range pt.Groups {
		names = append(names, g.Name)
		if g.Name == "vpn/Deployment/sonarr" {
			if len(g.Members) != 4 || len(g.Receivers) != 4 {
				t.Errorf("sonarr group: %+v", g)
			}
		}
	}
	// A pod without a controller belongs to no workload.
	if !reflect.DeepEqual(names, []string{"vpn/Deployment/radarr", "vpn/Deployment/sonarr"}) {
		t.Errorf("groups %v", names)
	}
	if len(pt.Pairs) != 0 {
		t.Errorf("pairs %+v", pt.Pairs)
	}
}

func TestPeersAnnotationCannotWidenTheScope(t *testing.T) {
	cfg := testConfig(t, "-peer-traffic=workload")
	pods := []*corev1.Pod{
		mkPod("a", "10.42.1.5", 0, withAnn(annot.KeyPeers, "cluster")),
		mkPod("b", "10.42.1.6", 1, withAnn(annot.KeyPeers, "other/x")),
	}
	tbl, _ := BuildTable(cfg.Addr, addr.IPv4, pods)
	pt, problems := buildPeerTraffic(tbl.Peers, cfg.PeerTraffic)
	if got := reasons(problems, "vpn/a"); !reflect.DeepEqual(got, []string{"PeersOutOfScope"}) {
		t.Errorf("problems of a: %v", got)
	}
	if got := reasons(problems, "vpn/b"); !reflect.DeepEqual(got, []string{"PeersOutOfScope"}) {
		t.Errorf("problems of b: %v", got)
	}
	if len(pt.Pairs) != 0 {
		t.Errorf("pairs %+v", pt.Pairs)
	}
}

func TestDirectoryBeforeTheFirstTable(t *testing.T) {
	var d directory
	if _, _, ok := d.Lookup("vpn", "a"); ok {
		t.Error("lookup in an empty directory")
	}
	if _, _, ok := d.Reverse(netip.MustParseAddr("198.18.0.5")); ok {
		t.Error("reverse in an empty directory")
	}
}

// The pod IP of a terminating pod whose client stopped may belong to a new pod,
// so it is neither a peer nor a source of the control port.
func TestBuildTableDropsStoppedTerminatingPodFromSources(t *testing.T) {
	cfg := testConfig(t)
	now := metav1.Now()
	tbl, _ := BuildTable(cfg.Addr, addr.IPv4, []*corev1.Pod{
		mkPod("dying", "10.42.1.5", 1, func(p *corev1.Pod) { p.DeletionTimestamp = &now }, sidecarStopped),
	})
	if len(tbl.Peers) != 0 || len(tbl.PodIPs) != 0 {
		t.Errorf("peers %v, pod IPs %v", keys(tbl), tbl.PodIPs)
	}
}
