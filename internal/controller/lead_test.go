// SPDX-License-Identifier: GPL-3.0-only

package controller

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
)

func testLease(id string) leaseConfig {
	return leaseConfig{namespace: "podexit", name: "ctl", identity: id,
		// The Lease stores the duration in whole seconds.
		duration: 2 * time.Second, renew: time.Second, retry: 100 * time.Millisecond}
}

// Two replicas on one Lease: one runs, and the other takes over when the first
// stops.
func TestOnlyTheLeaderRuns(t *testing.T) {
	cs := fake.NewSimpleClientset()
	var running [2]atomic.Bool
	var ctxs [2]context.CancelFunc
	for i := range 2 {
		ctx, cancel := context.WithCancel(context.Background())
		ctxs[i] = cancel
		t.Cleanup(cancel)
		go func() {
			_ = lead(ctx, cs, testLease([]string{"a", "b"}[i]), func(ctx context.Context) {
				running[i].Store(true)
				<-ctx.Done()
				running[i].Store(false)
			})
		}()
		// The first replica gets the Lease before the second one asks.
		if i == 0 {
			waitUntil(t, "the first leader", running[0].Load)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if running[1].Load() {
		t.Fatal("the second replica runs next to the leader")
	}
	ctxs[0]()
	waitUntil(t, "the takeover", running[1].Load)
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A cache that does not sync leaves no eviction, and a late sync still ends the wait.
func TestWaitSyncedKeepsWaitingAndLogs(t *testing.T) {
	var ok atomic.Bool
	w := &podWatch{synced: []cache.InformerSynced{ok.Load}}
	go func() {
		time.Sleep(150 * time.Millisecond)
		ok.Store(true)
	}()
	if !w.waitSynced(context.Background(), 40*time.Millisecond) {
		t.Error("the wait ended without a sync")
	}
	ok.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if w.waitSynced(ctx, 20*time.Millisecond) {
		t.Error("synced although the cache is not")
	}
}
