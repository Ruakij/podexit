// SPDX-License-Identifier: GPL-3.0-only

package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/inject"
)

var (
	ipsA = []netip.Addr{netip.MustParseAddr("10.43.0.5"), netip.MustParseAddr("fd43::5")}
	ipsB = []netip.Addr{netip.MustParseAddr("10.43.0.6"), netip.MustParseAddr("fd43::5")}
	t0   = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
)

func testInject(t *testing.T) inject.Config {
	t.Helper()
	a, err := addr.New(netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	return inject.Config{
		Shared: config.Shared{
			ClientArgs: config.ClientArgs{
				Addressing:        config.Addressing{PodCIDRIPv4: "10.42.0.0/16", TunnelIPv4: "198.18.0.0/15"},
				LocalCIDRs:        config.List{"10.0.0.0/8"},
				TunnelDriver:      "fou",
				TunnelOuterFamily: "ipv4",
				TunnelTimeout:     30 * time.Second,
				FOUPortIPv4:       5555,
				FOUPortIPv6:       5556,
				GUEPort:           5557,
				VXLANID:           42,
				VXLANPort:         4789,
			},
			GatewayService: "gw.vpn.svc.cluster.local",
			Image:          "img:1",
			ClusterDomain:  "cluster.local",
		},
		Version: "1.0.0",
		Addr:    a,
	}
}

// fakeGateway answers the lookup and the configuration like the cluster does.
type fakeGateway struct {
	ips       []netip.Addr
	lookupErr error
	cfg       control.Config
	fetchErr  error
	asked     []string
}

func (f *fakeGateway) gateway(ic inject.Config) *gateway {
	return &gateway{
		service: ic.Shared.GatewayService,
		digest:  ic.ConfigDigest(),
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			f.asked = append(f.asked, host)
			return f.ips, f.lookupErr
		},
		fetch: func(_ context.Context, hostport string) (control.Config, error) {
			f.asked = append(f.asked, hostport)
			return f.cfg, f.fetchErr
		},
	}
}

func TestClusterIPs(t *testing.T) {
	ic := testInject(t)
	f := &fakeGateway{ips: []netip.Addr{
		netip.MustParseAddr("fd43::5"), netip.MustParseAddr("::ffff:10.43.0.5"), netip.MustParseAddr("10.43.0.5"),
	}}
	got, err := f.gateway(ic).clusterIPs(context.Background())
	if err != nil || !reflect.DeepEqual(got, ipsA) {
		t.Fatalf("got %v, %v, want %v", got, err, ipsA)
	}
	if want := []string{"gw.vpn.svc.cluster.local."}; !reflect.DeepEqual(f.asked, want) {
		t.Errorf("looked up %v, want the fully qualified %v", f.asked, want)
	}

	f.ips = nil
	if _, err := f.gateway(ic).clusterIPs(context.Background()); err == nil {
		t.Error("an empty answer is no result")
	}
	f.lookupErr = errors.New("no such host")
	if _, err := f.gateway(ic).clusterIPs(context.Background()); err == nil {
		t.Error("a failed lookup is no result")
	}
}

func TestReady(t *testing.T) {
	ic := testInject(t)
	f := &fakeGateway{cfg: control.Config{ConfigDigest: ic.ConfigDigest(), GatewayIPs: []netip.Addr{netip.MustParseAddr("10.42.0.9")}}}
	g := f.gateway(ic)
	if err := g.ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := net.JoinHostPort("gw.vpn.svc.cluster.local", "4790"); !reflect.DeepEqual(f.asked, []string{want}) {
		t.Errorf("asked %v, want %s", f.asked, want)
	}
	f.cfg.ConfigDigest = "0123456789abcdef"
	if err := g.ready(context.Background()); err == nil {
		t.Error("a gateway with another configDigest is ready")
	}
	f.cfg.ConfigDigest = ic.ConfigDigest()
	f.fetchErr = errors.New("connection refused")
	if err := g.ready(context.Background()); err == nil {
		t.Error("a gateway that does not answer is ready")
	}
}

func TestTracker(t *testing.T) {
	now := t0
	tr := &tracker{now: func() time.Time { return now }}
	if got := tr.observe("a"); !got.Equal(t0) {
		t.Fatalf("first since = %v", got)
	}
	now = t0.Add(time.Hour)
	if got := tr.observe("a"); !got.Equal(t0) {
		t.Errorf("the same digest moved since to %v", got)
	}
	if got := tr.observe("b"); !got.Equal(now) {
		t.Errorf("a new digest kept since %v", got)
	}
}

type pod struct {
	name    string
	digest  string
	created time.Time
	owned   bool
	// ready sets the Ready condition.
	ready bool
	// kind is the kind of the owner, ReplicaSet if empty, owner its name, rs if empty.
	kind, owner string
	mod         func(*corev1.Pod)
}

func mkPod(ns string, d pod) *corev1.Pod {
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: ns, Name: d.name, UID: types.UID("uid-" + d.name),
		CreationTimestamp: metav1.NewTime(d.created),
	}}
	if d.digest != "" {
		p.Annotations = map[string]string{annot.KeyInjected: d.digest}
	}
	if d.owned {
		yes := true
		kind, owner := d.kind, d.owner
		if kind == "" {
			kind = "ReplicaSet"
		}
		if owner == "" {
			owner = "rs"
		}
		p.OwnerReferences = []metav1.OwnerReference{{Kind: kind, Name: owner, UID: types.UID(owner), Controller: &yes}}
	}
	if d.ready {
		p.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
	}
	if d.mod != nil {
		d.mod(p)
	}
	return p
}

type rig struct {
	ic      inject.Config
	gw      *fakeGateway
	tr      *tracker
	e       *evictor
	pods    []*corev1.Pod
	evicted []*corev1.Pod
	now     time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{ic: testInject(t), now: t0}
	r.gw = &fakeGateway{ips: ipsA, cfg: control.Config{ConfigDigest: r.ic.ConfigDigest()}}
	r.tr = &tracker{now: func() time.Time { return r.now }}
	r.e = &evictor{
		inject: r.ic, gw: r.gw.gateway(r.ic), tracker: r.tr,
		pods:     func() ([]*corev1.Pod, error) { return r.pods, nil },
		evict:    func(_ context.Context, p *corev1.Pod) error { r.evicted = append(r.evicted, p); return nil },
		bypassed: map[string]bool{}, reported: map[string]bool{},
	}
	return r
}

func names(ps []*corev1.Pod) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Namespace+"/"+p.Name)
	}
	return out
}

func TestEvictsTheOldestStalePodOnePerPass(t *testing.T) {
	r := newRig(t)
	cur := r.ic.PodDigest(ipsA)
	old := r.ic.PodDigest(ipsB)
	r.now = t0.Add(time.Hour)
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "current", digest: cur, created: t0, owned: true}),
		mkPod("vpn", pod{name: "newer", digest: old, created: t0.Add(2 * time.Minute), owned: true}),
		mkPod("vpn", pod{name: "oldest", digest: old, created: t0.Add(time.Minute), owned: true}),
		mkPod("vpn", pod{name: "unrouted", created: t0, owned: true}),
		mkPod("vpn", pod{name: "orphan", digest: old, created: t0.Add(-time.Hour)}),
		mkPod("vpn", pod{name: "done", digest: old, created: t0, owned: true, mod: func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded }}),
		mkPod("vpn", pod{name: "host", digest: old, created: t0, owned: true, mod: func(p *corev1.Pod) { p.Spec.HostNetwork = true }}),
		mkPod("vpn", pod{name: "going", digest: old, created: t0, owned: true, mod: func(p *corev1.Pod) { p.DeletionTimestamp = &metav1.Time{Time: t0} }}),
	}
	r.e.pass(context.Background())
	// The pod without a sidecar is older than the stale ones and is evicted first.
	if want := []string{"vpn/unrouted"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Fatalf("evicted %v, want %v", names(r.evicted), want)
	}
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "newer", digest: old, created: t0.Add(2 * time.Minute), owned: true}),
		mkPod("vpn", pod{name: "oldest", digest: old, created: t0.Add(time.Minute), owned: true}),
		mkPod("vpn", pod{name: "orphan", digest: old, created: t0.Add(-time.Hour)}),
	}
	r.evicted = nil
	r.e.pass(context.Background())
	if want := []string{"vpn/oldest"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Errorf("evicted %v, want %v", names(r.evicted), want)
	}
}

// A change of the cluster IPs of the Service stales every pod, although the
// configuration is the same.
func TestClusterIPChangeStalesPods(t *testing.T) {
	r := newRig(t)
	r.now = t0.Add(time.Hour)
	r.pods = []*corev1.Pod{mkPod("vpn", pod{name: "a", digest: r.ic.PodDigest(ipsA), created: t0, owned: true})}
	r.e.pass(context.Background())
	if len(r.evicted) != 0 {
		t.Fatalf("evicted %v with matching cluster IPs", names(r.evicted))
	}
	r.gw.ips = ipsB
	r.e.pass(context.Background())
	if want := []string{"vpn/a"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Errorf("evicted %v, want %v", names(r.evicted), want)
	}
}

func TestNoEvictionWithoutLookupOrGateway(t *testing.T) {
	for name, mod := range map[string]func(*rig){
		"lookup fails":    func(r *rig) { r.gw.lookupErr = errors.New("no such host") },
		"lookup is empty": func(r *rig) { r.gw.ips = nil },
		"gateway down":    func(r *rig) { r.gw.fetchErr = errors.New("connection refused") },
		"gateway differs": func(r *rig) { r.gw.cfg.ConfigDigest = "0123456789abcdef" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.now = t0.Add(time.Hour)
			r.pods = []*corev1.Pod{mkPod("vpn", pod{name: "a", digest: "stale", created: t0, owned: true})}
			mod(r)
			r.e.pass(context.Background())
			if len(r.evicted) != 0 {
				t.Errorf("evicted %v", names(r.evicted))
			}
		})
	}
}

// A stale pod created after the controller rendered the current pod digest did not
// pass through the webhook, so that pod is skipped. The older stale pods of its
// namespace are evicted.
func TestBypassedPodIsSkippedAndTheNamespaceGoesOn(t *testing.T) {
	r := newRig(t)
	r.tr.observe(r.ic.PodDigest(ipsA)) // since = t0
	r.now = t0.Add(time.Hour)
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "bypassed", digest: "stale", created: t0.Add(2 * rolloutWindow), owned: true}),
		mkPod("vpn", pod{name: "old", digest: "stale", created: t0.Add(-time.Hour), owned: true}),
	}
	r.e.pass(context.Background())
	if want := []string{"vpn/old"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Fatalf("evicted %v, want %v", names(r.evicted), want)
	}
	r.evicted = nil
	r.pods = r.pods[:1]
	r.e.pass(context.Background())
	if len(r.evicted) != 0 {
		t.Errorf("evicted %v, only the bypassed pod is left", names(r.evicted))
	}
	// Within the rollout window after since the pod may come from a controller of the
	// previous release, so it is evicted.
	r = newRig(t)
	r.tr.observe(r.ic.PodDigest(ipsA))
	r.pods = []*corev1.Pod{mkPod("vpn", pod{name: "late", digest: "stale", created: t0.Add(rolloutWindow + time.Second), owned: true})}
	r.e.pass(context.Background())
	if len(r.evicted) != 0 {
		t.Errorf("evicted %v after the rollout window", names(r.evicted))
	}
	r.pods = []*corev1.Pod{mkPod("vpn", pod{name: "rollout", digest: "stale", created: t0.Add(rolloutWindow - time.Second), owned: true})}
	r.e.pass(context.Background())
	if want := []string{"vpn/rollout"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Errorf("evicted %v, want %v", names(r.evicted), want)
	}
}

// A ready stale pod waits while its owner has a pod that is not ready, a stale pod
// that is not ready goes at once, and another owner is not held back.
func TestOwnerWithAnUnreadyPodKeepsItsReadyPods(t *testing.T) {
	r := newRig(t)
	cur := r.ic.PodDigest(ipsA)
	r.now = t0.Add(time.Hour)
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "a-ready", digest: "stale", created: t0, owned: true, ready: true, owner: "rs-a"}),
		mkPod("vpn", pod{name: "a-new", digest: cur, created: t0.Add(time.Minute), owned: true, owner: "rs-a"}),
	}
	r.e.pass(context.Background())
	if len(r.evicted) != 0 {
		t.Fatalf("evicted %v while the owner has a pod that is not ready", names(r.evicted))
	}
	r.pods = append(r.pods, mkPod("vpn", pod{name: "b-ready", digest: "stale", created: t0.Add(time.Hour), owned: true, ready: true, owner: "rs-b"}))
	r.e.pass(context.Background())
	if want := []string{"vpn/b-ready"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Fatalf("evicted %v, want the pod of the other owner", names(r.evicted))
	}
	r.evicted = nil
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "a-ready", digest: "stale", created: t0, owned: true, ready: true, owner: "rs-a"}),
		mkPod("vpn", pod{name: "a-broken", digest: "stale", created: t0.Add(time.Minute), owned: true, owner: "rs-a"}),
	}
	r.e.pass(context.Background())
	if want := []string{"vpn/a-broken"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Errorf("evicted %v, want the stale pod that is not ready", names(r.evicted))
	}
	// A pod of a ReplicaSet that is going away does not hold the owner.
	r.evicted = nil
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "a-ready", digest: "stale", created: t0, owned: true, ready: true, owner: "rs-a"}),
		mkPod("vpn", pod{name: "a-going", digest: "stale", created: t0.Add(time.Minute), owned: true, owner: "rs-a",
			mod: func(p *corev1.Pod) { p.DeletionTimestamp = &metav1.Time{Time: t0} }}),
	}
	r.e.pass(context.Background())
	if want := []string{"vpn/a-ready"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Errorf("evicted %v, want the ready pod", names(r.evicted))
	}
}

// captureLog returns what klog writes until the test ends.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	klog.LogToStderr(false)
	klog.SetOutputBySeverity("INFO", &buf)
	t.Cleanup(func() {
		klog.Flush()
		klog.SetOutputBySeverity("INFO", nil)
		klog.LogToStderr(true)
	})
	return &buf
}

// A StatefulSet and a DaemonSet replace a pod only once it is gone, so a
// terminating one holds back its owner, and no other.
func TestTerminatingPodHoldsBackItsStatefulSetOrDaemonSet(t *testing.T) {
	for _, kind := range []string{"StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			r := newRig(t)
			r.now = t0.Add(time.Hour)
			member := func(name, owner string, mod func(*corev1.Pod)) *corev1.Pod {
				return mkPod("vpn", pod{name: name, digest: "stale", created: t0, owned: true, ready: true, kind: kind, owner: owner, mod: mod})
			}
			r.pods = []*corev1.Pod{
				member("db-0", "db", func(p *corev1.Pod) { p.DeletionTimestamp = &metav1.Time{Time: t0} }),
				member("db-1", "db", nil),
			}
			logs := captureLog(t)
			r.e.pass(context.Background())
			r.e.pass(context.Background())
			if len(r.evicted) != 0 {
				t.Fatalf("evicted %v while db-0 terminates", names(r.evicted))
			}
			klog.Flush()
			if got := strings.Count(logs.String(), `holds back the eviction of the stale pods of its owner" pod="vpn/db-0"`); got != 1 {
				t.Errorf("%d log lines name the terminating pod, want 1:\n%s", got, logs)
			}
			r.pods = append(r.pods, member("web-0", "web", nil))
			r.e.pass(context.Background())
			if want := []string{"vpn/web-0"}; !reflect.DeepEqual(names(r.evicted), want) {
				t.Errorf("evicted %v, want the pod of the other owner", names(r.evicted))
			}
		})
	}
}

// A Job pod with a stale sidecar finishes, a Job pod without a sidecar bypasses the
// gateway and goes.
func TestJobPodsWithASidecarAreNotEvicted(t *testing.T) {
	r := newRig(t)
	r.now = t0.Add(time.Hour)
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "job-stale", digest: "stale", created: t0, owned: true, ready: true, kind: "Job", owner: "j1"}),
	}
	r.e.pass(context.Background())
	if len(r.evicted) != 0 {
		t.Fatalf("evicted %v, a Job pod with a sidecar finishes", names(r.evicted))
	}
	r.pods = append(r.pods, mkPod("vpn", pod{name: "job-bare", created: t0.Add(time.Minute), owned: true, ready: true, kind: "Job", owner: "j2"}))
	r.e.pass(context.Background())
	if want := []string{"vpn/job-bare"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Errorf("evicted %v, want the Job pod without a sidecar", names(r.evicted))
	}
}

// A change of the cluster IPs moves since, so pods created before the change are
// evicted although they carry the digest of the old IPs.
func TestIPChangeMovesSince(t *testing.T) {
	r := newRig(t)
	r.pods = []*corev1.Pod{mkPod("vpn", pod{name: "a", digest: r.ic.PodDigest(ipsA), created: t0.Add(30 * time.Minute), owned: true})}
	r.now = t0
	r.e.pass(context.Background())
	r.now = t0.Add(time.Hour)
	r.gw.ips = ipsB
	r.e.pass(context.Background())
	if want := []string{"vpn/a"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Errorf("evicted %v, want %v", names(r.evicted), want)
	}
}

func TestEvictionRefusedKeepsGoing(t *testing.T) {
	r := newRig(t)
	r.now = t0.Add(time.Hour)
	r.pods = []*corev1.Pod{mkPod("vpn", pod{name: "a", digest: "stale", created: t0, owned: true})}
	r.e.evict = func(context.Context, *corev1.Pod) error { return errors.New("would violate the PodDisruptionBudget") }
	r.e.pass(context.Background())
	r.e.evict = func(_ context.Context, p *corev1.Pod) error { r.evicted = append(r.evicted, p); return nil }
	r.e.pass(context.Background())
	if len(r.evicted) != 1 {
		t.Errorf("evicted %v after a refusal", names(r.evicted))
	}
}

// A PodDisruptionBudget may never allow one pod to go, the others still do, one per
// pass.
func TestRefusedPodDoesNotHoldBackTheOthers(t *testing.T) {
	r := newRig(t)
	r.now = t0.Add(time.Hour)
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "a", digest: "stale", created: t0, owned: true, ready: true, owner: "rs-a"}),
		mkPod("vpn", pod{name: "b", digest: "stale", created: t0.Add(time.Minute), owned: true, ready: true, owner: "rs-b"}),
		mkPod("vpn", pod{name: "c", digest: "stale", created: t0.Add(2 * time.Minute), owned: true, ready: true, owner: "rs-c"}),
	}
	for name, refusal := range map[string]error{
		"budget": apierrors.NewTooManyRequests("would violate the PodDisruptionBudget", 10),
		"gone":   apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, "a"),
	} {
		r.evicted = nil
		r.e.evict = func(_ context.Context, p *corev1.Pod) error {
			if p.Name == "a" {
				return refusal
			}
			r.evicted = append(r.evicted, p)
			return nil
		}
		r.e.pass(context.Background())
		if want := []string{"vpn/b"}; !reflect.DeepEqual(names(r.evicted), want) {
			t.Errorf("%s: evicted %v, want %v", name, names(r.evicted), want)
		}
	}
}

// The API server may carry out an eviction and the client see an error all the same.
func TestAmbiguousEvictionErrorEndsThePass(t *testing.T) {
	for name, failure := range map[string]error{
		"client deadline": context.DeadlineExceeded,
		"504":             apierrors.NewTimeoutError("request timed out", 10),
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.now = t0.Add(time.Hour)
			r.pods = []*corev1.Pod{
				mkPod("vpn", pod{name: "a", digest: "stale", created: t0, owned: true}),
				mkPod("vpn", pod{name: "b", digest: "stale", created: t0, owned: true}),
			}
			r.e.evict = func(_ context.Context, p *corev1.Pod) error {
				r.evicted = append(r.evicted, p)
				return failure
			}
			r.e.pass(context.Background())
			if want := []string{"vpn/a"}; !reflect.DeepEqual(names(r.evicted), want) {
				t.Errorf("evicted %v, want %v", names(r.evicted), want)
			}
		})
	}
}

// The API server answers 500 for a pod that two PodDisruptionBudgets select, and
// 403 for some states of a budget, every time.
func TestPermanentlyFailingPodDoesNotHoldBackTheOthers(t *testing.T) {
	for name, failure := range map[string]error{
		"500": apierrors.NewInternalError(errors.New("this pod has more than one PodDisruptionBudget")),
		"403": apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "a", errors.New("too many pending disruptions")),
	} {
		for _, tt := range []struct {
			failing, tried []string
		}{
			{[]string{"a"}, []string{"a", "b", "c", "d", "a", "a", "a"}},
			{[]string{"a", "b"}, []string{"a", "b", "c", "d", "a", "b", "a"}},
		} {
			t.Run(fmt.Sprintf("%s %v", name, tt.failing), func(t *testing.T) {
				r := newRig(t)
				r.now = t0.Add(time.Hour)
				for i, n := range []string{"a", "b", "c", "d"} {
					r.pods = append(r.pods, mkPod("vpn", pod{name: n, digest: "stale", created: t0.Add(time.Duration(i) * time.Minute), owned: true, ready: true, owner: "rs-" + n}))
				}
				var tried []string
				r.e.evict = func(_ context.Context, p *corev1.Pod) error {
					tried = append(tried, p.Name)
					if slices.Contains(tt.failing, p.Name) {
						return failure
					}
					r.pods = slices.DeleteFunc(slices.Clone(r.pods), func(q *corev1.Pod) bool { return q == p })
					return nil
				}
				for pass := range tt.tried {
					r.e.pass(context.Background())
					if len(tried) != pass+1 {
						t.Fatalf("tried %v after %d passes, want one eviction per pass", tried, pass+1)
					}
				}
				if !slices.Equal(tried, tt.tried) {
					t.Errorf("tried %v, want %v", tried, tt.tried)
				}
				r.pods = nil
				r.e.pass(context.Background())
				if len(r.e.failed) != 0 {
					t.Errorf("failures %v of pods that are gone", r.e.failed)
				}
			})
		}
	}
}

// sidecar gives the pod the client container the webhook renders for ips, with the
// shared flags of ic.
func sidecar(ic inject.Config, ips []netip.Addr) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Spec.InitContainers = []corev1.Container{inject.Container(ic, ips, annot.Annotations{})}
	}
}

// withArgs replaces the arguments of the client container.
func withArgs(args ...string) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Spec.InitContainers = []corev1.Container{{Name: inject.ContainerName, Args: args}}
	}
}

func TestCutOff(t *testing.T) {
	r := newRig(t)
	ic := r.ic
	wire := "-wire-digest=" + ic.Shared.WireDigest()
	ips := "-gateway-ips=" + inject.GatewayIPsArg(ipsA)
	other := ic
	other.Shared.TunnelDriver = "ipip"
	older := ic
	older.Version = "0.9.0"
	older.Shared.Image = "img:0"
	for name, tt := range map[string]struct {
		mod  func(*corev1.Pod)
		want bool
	}{
		"current sidecar":      {sidecar(ic, ipsA), false},
		"other order of IPs":   {sidecar(ic, []netip.Addr{ipsA[1], ipsA[0]}), false},
		"older release, image": {sidecar(older, ipsA), false},
		"wire digest differs":  {sidecar(other, ipsA), true},
		"gateway IPs differ":   {sidecar(ic, ipsB), true},
		"no wire digest":       {withArgs("client", ips), true},
		"no gateway IPs":       {withArgs("client", wire), true},
		"empty wire digest":    {withArgs("client", ips, "-wire-digest="), true},
		"no sidecar":           {nil, true},
		"both match":           {withArgs("client", wire, ips), false},
	} {
		if got := r.e.cutOff(mkPod("vpn", pod{name: "p", digest: "stale", mod: tt.mod}), ipsA); got != tt.want {
			t.Errorf("%s: cutOff = %v, want %v", name, got, tt.want)
		}
	}
	if other.Shared.WireDigest() == ic.Shared.WireDigest() {
		t.Fatal("the test config does not change the wire digest")
	}
	if older.Shared.WireDigest() != ic.Shared.WireDigest() || older.PodDigest(ipsA) == ic.PodDigest(ipsA) {
		t.Fatal("the older config must keep the wire digest and change the pod digest")
	}
}

func TestEvictionWindow(t *testing.T) {
	win, err := config.ParseWindow("22:00-04:00")
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t)
	r.e.window = win
	r.e.now = func() time.Time { return r.now }
	older := r.ic
	older.Version = "0.9.0"
	broken := r.ic
	broken.Shared.TunnelDriver = "ipip"
	r.pods = []*corev1.Pod{
		mkPod("vpn", pod{name: "compat-old", digest: "stale", created: t0, owned: true, mod: sidecar(older, ipsA)}),
		mkPod("vpn", pod{name: "compat-new", digest: "stale", created: t0.Add(time.Minute), owned: true, mod: sidecar(older, ipsA)}),
	}
	pass := func(at string) []string {
		r.evicted = nil
		v, _ := time.Parse("15:04", at)
		r.now = time.Date(2026, 1, 2, v.Hour(), v.Minute(), 0, 0, time.UTC)
		r.e.pass(context.Background())
		return names(r.evicted)
	}
	if got := pass("12:00"); len(got) != 0 {
		t.Fatalf("evicted %v outside the window", got)
	}
	if r.e.waiting != 2 {
		t.Errorf("waiting = %d, want 2", r.e.waiting)
	}
	if got := pass("04:00"); len(got) != 0 {
		t.Fatalf("evicted %v at the end of the window", got)
	}
	if got, want := pass("23:30"), []string{"vpn/compat-old"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("evicted %v inside the window, want %v", got, want)
	}
	if r.e.waiting != 0 {
		t.Errorf("waiting = %d inside the window", r.e.waiting)
	}
	if got, want := pass("01:00"), []string{"vpn/compat-old"}; !reflect.DeepEqual(got, want) {
		t.Errorf("evicted %v after midnight, want %v", got, want)
	}

	// Pods that are cut off go first and at any time, a younger one before an older
	// compatible one.
	r.pods = append(r.pods,
		mkPod("vpn", pod{name: "wire", digest: "stale", created: t0.Add(time.Hour), owned: true, mod: sidecar(broken, ipsA)}),
		mkPod("vpn", pod{name: "ips", digest: "stale", created: t0.Add(2 * time.Hour), owned: true, mod: sidecar(r.ic, ipsB)}),
	)
	if got, want := pass("12:00"), []string{"vpn/wire"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("evicted %v outside the window, want %v", got, want)
	}
	if r.e.waiting != 2 {
		t.Errorf("waiting = %d, want the 2 compatible pods", r.e.waiting)
	}
	r.pods = append(r.pods[:2:2], r.pods[3])
	if got, want := pass("12:00"), []string{"vpn/ips"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("evicted %v, want %v", got, want)
	}
	r.pods = r.pods[:2]
	if got := pass("12:00"); len(got) != 0 {
		t.Errorf("evicted %v while only compatible pods are left", got)
	}
	if got, want := pass("22:00"), []string{"vpn/compat-old"}; !reflect.DeepEqual(got, want) {
		t.Errorf("evicted %v at the start of the window, want %v", got, want)
	}
}

// Without a window the compatible pods go at any time, one per pass.
func TestNoWindowEvictsCompatiblePods(t *testing.T) {
	r := newRig(t)
	older := r.ic
	older.Version = "0.9.0"
	r.pods = []*corev1.Pod{mkPod("vpn", pod{name: "a", digest: "stale", created: t0, owned: true, mod: sidecar(older, ipsA)})}
	r.e.pass(context.Background())
	if want := []string{"vpn/a"}; !reflect.DeepEqual(names(r.evicted), want) {
		t.Errorf("evicted %v, want %v", names(r.evicted), want)
	}
}

func TestStartupCheckGate(t *testing.T) {
	c := newStartupCheck()
	if c.gate() == nil {
		t.Error("the gate is open before the check finished")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if c.wait(ctx) {
		t.Error("wait returned true before the check finished")
	}
	c.finish(nil)
	if err := c.gate(); err != nil {
		t.Errorf("gate = %v after the check passed", err)
	}
	if !c.wait(context.Background()) {
		t.Error("wait returned false after the check passed")
	}

	f := newStartupCheck()
	f.finish(errOverlap)
	if err := f.gate(); !errors.Is(err, errOverlap) {
		t.Errorf("gate = %v, want the failure", err)
	}
	if f.wait(context.Background()) {
		t.Error("wait returned true after the check failed")
	}
}
