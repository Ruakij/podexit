// SPDX-License-Identifier: GPL-3.0-only

package controller

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"
)

// podWatch is one pod informer per routed namespace. The RBAC of the controller is a
// Role per namespace, so a cluster wide informer would be denied.
type podWatch struct {
	factories []informers.SharedInformerFactory
	listers   []corelisters.PodLister
	synced    []cache.InformerSynced
}

func newPodWatch(cs kubernetes.Interface, namespaces []string) *podWatch {
	w := &podWatch{}
	for _, ns := range namespaces {
		f := informers.NewSharedInformerFactoryWithOptions(cs, 0, informers.WithNamespace(ns))
		inf := f.Core().V1().Pods()
		informer := inf.Informer()
		w.factories = append(w.factories, f)
		w.listers = append(w.listers, inf.Lister())
		w.synced = append(w.synced, informer.HasSynced)
	}
	return w
}

// start runs the informers until ctx ends.
func (w *podWatch) start(ctx context.Context) {
	for _, f := range w.factories {
		f.Start(ctx.Done())
	}
}

// waitSynced blocks until every cache holds the first list, false if ctx ends first.
// It logs an error every timeout while a cache is not synced, which is what a missing
// RBAC rule or a NetworkPolicy without API server egress looks like.
func (w *podWatch) waitSynced(ctx context.Context, timeout time.Duration) bool {
	for {
		wctx, cancel := context.WithTimeout(ctx, timeout)
		ok := cache.WaitForCacheSync(wctx.Done(), w.synced...)
		cancel()
		if ok {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		klog.ErrorS(nil, "the pod caches are not synced, so nothing is evicted: check that the API server is reachable (NetworkPolicy egress, cluster.apiServerCIDRs or cluster.localCIDRs) and that the Roles grant list and watch on pods",
			"after", timeout)
	}
}

// list returns the pods of every routed namespace. The pods are shared with the
// cache and must not be changed.
func (w *podWatch) list() ([]*corev1.Pod, error) {
	var out []*corev1.Pod
	for _, l := range w.listers {
		ps, err := l.List(labels.Everything())
		if err != nil {
			return nil, fmt.Errorf("list pods: %w", err)
		}
		out = append(out, ps...)
	}
	return out, nil
}
