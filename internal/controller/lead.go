// SPDX-License-Identifier: GPL-3.0-only

package controller

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/klog/v2"
)

// serviceAccountNamespaceFile holds the namespace of the pod.
const serviceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// orPodNamespace returns ns, or the namespace of the service account if ns is empty.
func orPodNamespace(ns string) (string, error) {
	if ns != "" {
		return ns, nil
	}
	b, err := os.ReadFile(serviceAccountNamespaceFile)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// leaseConfig names the Lease and sets its timing.
type leaseConfig struct {
	namespace, name, identity string
	// duration, renew and retry are the LeaseDuration, RenewDeadline and RetryPeriod
	// of client-go.
	duration, renew, retry time.Duration
}

// newLeaseConfig returns the production timing: a replica that dies hands over after
// 15 s.
func newLeaseConfig(namespace, name string) (leaseConfig, error) {
	namespace, err := orPodNamespace(namespace)
	if err != nil {
		return leaseConfig{}, fmt.Errorf("lease namespace: %w (set -lease-namespace)", err)
	}
	id, err := os.Hostname()
	if err != nil || id == "" {
		return leaseConfig{}, fmt.Errorf("lease identity: no hostname: %w", err)
	}
	return leaseConfig{namespace: namespace, name: name, identity: id,
		duration: 15 * time.Second, renew: 10 * time.Second, retry: 2 * time.Second}, nil
}

// lead runs run on the replica that holds the Lease and cancels its context when the
// Lease is lost. It returns when ctx ends. Replicas that are not the leader wait.
func lead(ctx context.Context, cs kubernetes.Interface, lc leaseConfig, run func(ctx context.Context)) error {
	lock := &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Name: lc.name, Namespace: lc.namespace},
		Client:     cs.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{Identity: lc.identity},
	}
	ref := klog.KRef(lc.namespace, lc.name)
	var leading atomic.Bool
	le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:            lock,
		LeaseDuration:   lc.duration,
		RenewDeadline:   lc.renew,
		RetryPeriod:     lc.retry,
		ReleaseOnCancel: true,
		Name:            lc.name,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(ctx context.Context) {
				leading.Store(true)
				klog.InfoS("holding the evict lease, this replica evicts", "lease", ref, "identity", lc.identity)
				run(ctx)
			},
			// client-go calls it whenever Run returns, also for a replica that never held
			// the lease.
			OnStoppedLeading: func() {
				if leading.Swap(false) {
					klog.InfoS("lost the evict lease", "lease", ref, "identity", lc.identity)
				}
			},
			OnNewLeader: func(id string) {
				if id != lc.identity {
					klog.InfoS("another replica holds the evict lease", "lease", ref, "identity", lc.identity, "holder", id)
				}
			},
		},
	})
	if err != nil {
		return fmt.Errorf("leader election: %w", err)
	}
	for ctx.Err() == nil {
		klog.InfoS("waiting for the evict lease", "lease", ref, "identity", lc.identity)
		le.Run(ctx)
	}
	return nil
}
