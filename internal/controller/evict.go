// SPDX-License-Identifier: GPL-3.0-only

package controller

import (
	"cmp"
	"context"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/inject"
)

// rolloutWindow is how long after the controller first rendered the current pod
// digest a pod may still be admitted with an older one: the controllers of the
// previous release stay in the Service endpoints until their readiness probe has
// seen the gateway change, and the clocks of the controller and the API server
// differ a little. A stale pod created within the window is not taken as a sign of
// a bypassed webhook.
const rolloutWindow = time.Minute

// evictFunc evicts a pod through the Eviction API. The UID precondition keeps a
// pod that took the name of the stale one safe.
func evictFunc(cs kubernetes.Interface) func(ctx context.Context, p *corev1.Pod) error {
	return func(ctx context.Context, p *corev1.Pod) error {
		ev := &policyv1.Eviction{
			ObjectMeta:    metav1.ObjectMeta{Namespace: p.Namespace, Name: p.Name},
			DeleteOptions: &metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &p.UID}},
		}
		return cs.CoreV1().Pods(p.Namespace).EvictV1(ctx, ev)
	}
}

type evictor struct {
	inject  inject.Config
	gw      *gateway
	tracker *tracker
	pods    func() ([]*corev1.Pod, error)
	evict   func(ctx context.Context, p *corev1.Pod) error

	// window is when pods whose sidecar still works are evicted, now reads the clock,
	// time.Now if nil.
	window config.Window
	now    func() time.Time

	// failed holds by pod the number of its last eviction that failed, counted in
	// failures. Such a pod waits behind all others.
	failed   map[types.UID]int
	failures int

	// bypassed, reported, held and waiting only serve the log lines, so they log a
	// change once.
	bypassed map[string]bool
	reported map[string]bool
	held     map[types.UID]bool
	waiting  int
}

// loop evicts one stale pod per interval until ctx ends.
func (e *evictor) loop(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.pass(ctx)
		}
	}
}

// pass evicts at most one stale pod: the oldest of the pods whose sidecar cannot
// work with the gateway, else the oldest of the others while the eviction window is
// open. A refused eviction (a PodDisruptionBudget, a pod that is gone) moves on to
// the next pod, as a budget may never allow it and would otherwise hold back all
// others. Any other error ends the pass, since the eviction may have happened all
// the same. In later passes such a pod goes after all others, and of several the
// one tried longest ago first: an error that stays, such as the one for a pod that
// two budgets select, would otherwise hold back all others.
//
// Staleness is the pod digest: the sidecar of a pod is stale when its injected
// annotation differs from the digest of the configuration and the cluster IPs of
// the gateway Service now. The cluster IPs come from one lookup per pass. Without
// a lookup result, or while the gateway does not answer with the own configDigest,
// nothing is evicted, as the recreated pod would be rejected or get the wrong
// sidecar again.
//
// A pod that is stale although it was created more than the rollout window after the
// controller saw the current pod digest did not pass through the webhook: its
// namespace or the pod is outside the webhook configuration. Evicting it only
// recreates it as stale, so that pod is skipped. Older stale pods of the namespace
// are evicted as before.
//
// A sidecar cannot work with the gateway when the wire digest or the gateway IPs in
// its arguments differ from the current ones, or when they are not there to read.
// Such a pod is already cut off, so it goes at any time. The other stale pods run
// an older release, image or other shared flags and still work, so they go only
// inside the window.
//
// Further pods that stay:
//   - A pod without an owner would be gone for good.
//   - A pod of a Job that has the sidecar finishes with it.
//   - A ready pod of an owner (ReplicaSet, StatefulSet, DaemonSet, Job) that has a pod
//     that is not ready: the owner is in a rollout or has lost capacity, and one
//     more eviction would add to it. A pod that is not ready itself still goes, it
//     serves nothing. A terminating pod of a StatefulSet or DaemonSet counts as
//     not ready, since those replace a pod only once it is gone.
//
// A pod without the sidecar (created before the namespace was routed) bypasses the
// gateway altogether, so it is a candidate even as a Job pod.
func (e *evictor) pass(ctx context.Context) {
	if err := e.gw.ready(ctx); err != nil {
		klog.InfoS("the gateway is not ready for this controller, no eviction", "err", err)
		return
	}
	ips, err := e.gw.clusterIPs(ctx)
	if err != nil {
		klog.InfoS("the gateway Service does not resolve, no eviction", "service", e.gw.service, "err", err)
		return
	}
	digest := e.inject.PodDigest(ips)
	since := e.tracker.observe(digest)
	pods, err := e.pods()
	if err != nil {
		klog.ErrorS(err, "list pods for the stale check")
		return
	}
	e.forgetGone(pods)
	stale := stalePods(pods, digest)
	late := e.noteBypassed(stale, since)
	e.noteOrphans(stale)
	unready := unreadyOwners(pods)
	e.noteHeld(stale, unready)
	var cutOff, working []*corev1.Pod
	for _, p := range stale {
		if !hasController(p) || late[podKey(p)] || finishes(p) || unready.blocks(p) {
			continue
		}
		if e.cutOff(p, ips) {
			cutOff = append(cutOff, p)
		} else {
			working = append(working, p)
		}
	}
	open := e.window.Contains(e.clock())
	if open {
		e.noteWaiting(0)
	} else {
		e.noteWaiting(len(working))
	}
	candidates := cutOff
	if open {
		candidates = append(candidates, working...)
	}
	// The pods without a failure keep their order.
	slices.SortStableFunc(candidates, func(a, b *corev1.Pod) int { return cmp.Compare(e.failed[a.UID], e.failed[b.UID]) })
	for _, victim := range candidates {
		err := e.evict(ctx, victim)
		if apierrors.IsTooManyRequests(err) || apierrors.IsNotFound(err) {
			klog.InfoS("eviction of a stale pod refused, trying the next", "pod", klog.KObj(victim), "err", err)
			continue
		}
		if err != nil {
			klog.ErrorS(err, "eviction of a stale pod failed", "pod", klog.KObj(victim))
			e.noteFailed(victim.UID)
			return
		}
		delete(e.failed, victim.UID)
		klog.InfoS("evicted a pod with a stale sidecar", "pod", klog.KObj(victim),
			"podDigest", victim.Annotations[annot.KeyInjected], "currentPodDigest", digest,
			"configDigest", e.inject.ConfigDigest(), "clusterIPs", addrStrings(ips))
		return
	}
}

func (e *evictor) noteFailed(uid types.UID) {
	if e.failed == nil {
		e.failed = map[types.UID]int{}
	}
	e.failures++
	e.failed[uid] = e.failures
}

// forgetGone drops the failures of the pods that do not exist anymore.
func (e *evictor) forgetGone(pods []*corev1.Pod) {
	present := make(map[types.UID]bool, len(pods))
	for _, p := range pods {
		present[p.UID] = true
	}
	maps.DeleteFunc(e.failed, func(uid types.UID, _ int) bool { return !present[uid] })
}

func (e *evictor) clock() time.Time {
	if e.now == nil {
		return time.Now()
	}
	return e.now()
}

// cutOff reports whether the sidecar of the pod cannot work with the gateway now: its
// wire digest or gateway IPs differ from the current ones, or it has none to read.
func (e *evictor) cutOff(p *corev1.Pod, ips []netip.Addr) bool {
	wire, ok := inject.ClientFlag(p, config.WireDigestFlag)
	if !ok || wire != e.inject.Shared.WireDigest() {
		return true
	}
	gw, ok := inject.ClientFlag(p, config.GatewayIPsFlag)
	return !ok || gw != inject.GatewayIPsArg(ips)
}

// noteWaiting logs the number of stale pods that wait for the window when it changes.
func (e *evictor) noteWaiting(n int) {
	if n > 0 && n != e.waiting {
		klog.InfoS("pods with a stale sidecar that still works wait for the eviction window", "pods", n, "window", e.window.String())
	}
	e.waiting = n
}

func podKey(p *corev1.Pod) string { return p.Namespace + "/" + p.Name + "/" + string(p.UID) }

// hasSidecar reports whether the pod went through the injection.
func hasSidecar(p *corev1.Pod) bool { return p.Annotations[annot.KeyInjected] != "" }

// finishes reports whether the pod belongs to a Job and has a sidecar: it ends by
// itself, an eviction would only cost its work.
func finishes(p *corev1.Pod) bool {
	o := metav1.GetControllerOf(p)
	return o != nil && o.Kind == "Job" && hasSidecar(p)
}

// owners holds the owners that have a pod that is not ready, each with the
// terminating pod that counts as such, nil without one.
type owners map[types.UID]*corev1.Pod

// unreadyOwners finds the owners with a pod that is not ready, over all live pods
// and the terminating ones of StatefulSets and DaemonSets. Those two replace a pod
// only once it is gone, a ReplicaSet creates the replacement at once.
func unreadyOwners(pods []*corev1.Pod) owners {
	out := owners{}
	for _, p := range pods {
		o := metav1.GetControllerOf(p)
		if o == nil {
			continue
		}
		switch {
		case p.DeletionTimestamp != nil && (o.Kind == "StatefulSet" || o.Kind == "DaemonSet"):
			out[o.UID] = p
		case live(p) && !ready(p) && out[o.UID] == nil:
			out[o.UID] = nil
		}
	}
	return out
}

// blocks reports whether a ready pod has to wait for its owner.
func (o owners) blocks(p *corev1.Pod) bool {
	c := metav1.GetControllerOf(p)
	if c == nil || !ready(p) {
		return false
	}
	_, ok := o[c.UID]
	return ok
}

// noteHeld logs once per owner which terminating pod holds back the eviction of
// its stale pods.
func (e *evictor) noteHeld(stale []*corev1.Pod, unready owners) {
	now := map[types.UID]bool{}
	for _, p := range stale {
		if !unready.blocks(p) {
			continue
		}
		o := metav1.GetControllerOf(p)
		by := unready[o.UID]
		if by == nil || now[o.UID] {
			continue
		}
		now[o.UID] = true
		if !e.held[o.UID] {
			klog.InfoS("a terminating pod holds back the eviction of the stale pods of its owner", "pod", klog.KObj(by), "kind", o.Kind, "owner", klog.KRef(p.Namespace, o.Name))
		}
	}
	e.held = now
}

// ready reports the Ready condition of the pod.
func ready(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// stalePods returns the live pods whose digest differs from own, oldest first. That
// includes pods without a sidecar, created before the namespace was routed.
func stalePods(pods []*corev1.Pod, own string) []*corev1.Pod {
	var out []*corev1.Pod
	for _, p := range pods {
		if live(p) && p.Annotations[annot.KeyInjected] != own {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			return a.CreationTimestamp.Before(&b.CreationTimestamp)
		}
		return a.Namespace+"/"+a.Name < b.Namespace+"/"+b.Name
	})
	return out
}

// live reports whether the pod has its own network namespace, runs or may still
// run and is not being deleted.
func live(p *corev1.Pod) bool {
	return !p.Spec.HostNetwork && p.DeletionTimestamp == nil &&
		p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed
}

// hasController reports whether a controller recreates the pod after an eviction.
func hasController(p *corev1.Pod) bool { return metav1.GetControllerOf(p) != nil }

// noteOrphans logs each stale pod without an owner once. Such a pod would be gone
// for good after an eviction, so it is left to be deleted by hand.
func (e *evictor) noteOrphans(stale []*corev1.Pod) {
	now := map[string]bool{}
	for _, p := range stale {
		if hasController(p) {
			continue
		}
		k := p.Namespace + "/" + p.Name
		now[k] = true
		if !e.reported[k] {
			klog.InfoS("the pod has a stale podexit sidecar and no controller, so it is not evicted: delete it by hand to get the current sidecar", "pod", klog.KObj(p))
		}
	}
	e.reported = now
}

// noteBypassed returns the stale pods created after the controller saw the current pod
// digest plus the rollout window, by podKey, and logs each of them once.
func (e *evictor) noteBypassed(stale []*corev1.Pod, since time.Time) map[string]bool {
	limit := since.Add(rolloutWindow)
	now := map[string]bool{}
	for _, p := range stale {
		if p.CreationTimestamp.Time.Before(limit) {
			continue
		}
		k := podKey(p)
		now[k] = true
		if !e.bypassed[k] {
			klog.ErrorS(nil, "a pod created after the controller rendered the current pod digest has a stale sidecar, so it did not pass through the webhook: it is not evicted, the webhook configuration has to cover its namespace and the pod",
				"pod", klog.KObj(p), "since", since)
		}
	}
	e.bypassed = now
	return now
}

func addrStrings(a []netip.Addr) []string {
	out := make([]string, len(a))
	for i, x := range a {
		out[i] = x.String()
	}
	return out
}
