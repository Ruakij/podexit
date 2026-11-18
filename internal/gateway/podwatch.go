// SPDX-License-Identifier: GPL-3.0-only

package gateway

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
)

// podWatch is one pod informer per routed namespace. The RBAC of the gateway is a
// Role per namespace, so a cluster wide informer would be denied.
type podWatch struct {
	factories []informers.SharedInformerFactory
	listers   []corelisters.PodLister
	synced    []cache.InformerSynced
}

// newPodWatch builds the informers. onChange runs on every add, update and delete,
// it must not block. resync re-delivers the cache at that interval, 0 switches it off.
func newPodWatch(cs kubernetes.Interface, namespaces []string, resync time.Duration, onChange func()) (*podWatch, error) {
	w := &podWatch{}
	handler := cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { onChange() },
		UpdateFunc: func(_, _ any) { onChange() },
		DeleteFunc: func(any) { onChange() },
	}
	for _, ns := range namespaces {
		f := informers.NewSharedInformerFactoryWithOptions(cs, resync, informers.WithNamespace(ns))
		inf := f.Core().V1().Pods()
		informer := inf.Informer()
		if _, err := informer.AddEventHandler(handler); err != nil {
			return nil, fmt.Errorf("watch pods of %s: %w", ns, err)
		}
		w.factories = append(w.factories, f)
		w.listers = append(w.listers, inf.Lister())
		w.synced = append(w.synced, informer.HasSynced)
	}
	return w, nil
}

// start runs the informers until ctx ends.
func (w *podWatch) start(ctx context.Context) {
	for _, f := range w.factories {
		f.Start(ctx.Done())
	}
}

// waitSynced blocks until every cache holds the first list, false if ctx ends first.
func (w *podWatch) waitSynced(ctx context.Context) bool {
	return cache.WaitForCacheSync(ctx.Done(), w.synced...)
}

// list returns the pods of every routed namespace. The pods are shared with the
// cache and must not be changed.
func (w *podWatch) list() ([]*corev1.Pod, error) {
	var out []*corev1.Pod
	for _, l := range w.listers {
		ps, err := l.List(labels.Everything())
		if err != nil {
			return nil, err
		}
		out = append(out, ps...)
	}
	return out, nil
}
