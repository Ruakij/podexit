// SPDX-License-Identifier: GPL-3.0-only

package dns

import (
	"net/netip"
	"sync"
)

// Directory maps routed pods to their tunnel addresses. The gateway implements it
// on top of its pod watch. Implementations are safe for concurrent use.
type Directory interface {
	// Lookup returns the tunnel addresses of the pod. An address of a family that
	// is off or that the pod does not have is the zero Addr. ok is false if the pod
	// is unknown.
	Lookup(namespace, pod string) (v4, v6 netip.Addr, ok bool)
	// Reverse returns the pod that owns the tunnel address a.
	Reverse(a netip.Addr) (namespace, pod string, ok bool)
}

type podKey struct{ namespace, pod string }

type podEntry struct{ v4, v6 netip.Addr }

// MemoryDirectory is a Directory held in memory, filled by Set.
type MemoryDirectory struct {
	mu   sync.RWMutex
	pods map[podKey]podEntry
	rev  map[netip.Addr]podKey
}

// NewMemoryDirectory returns an empty MemoryDirectory.
func NewMemoryDirectory() *MemoryDirectory {
	return &MemoryDirectory{pods: map[podKey]podEntry{}, rev: map[netip.Addr]podKey{}}
}

// Set registers the pod, replacing its earlier addresses. A zero Addr leaves the
// family out.
func (d *MemoryDirectory) Set(namespace, pod string, v4, v6 netip.Addr) {
	k := podKey{namespace, pod}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deleteLocked(k)
	d.pods[k] = podEntry{v4, v6}
	for _, a := range []netip.Addr{v4, v6} {
		if a.IsValid() {
			d.rev[a] = k
		}
	}
}

// Delete removes the pod.
func (d *MemoryDirectory) Delete(namespace, pod string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deleteLocked(podKey{namespace, pod})
}

func (d *MemoryDirectory) deleteLocked(k podKey) {
	e, ok := d.pods[k]
	if !ok {
		return
	}
	delete(d.pods, k)
	for _, a := range []netip.Addr{e.v4, e.v6} {
		if a.IsValid() && d.rev[a] == k {
			delete(d.rev, a)
		}
	}
}

// Lookup implements Directory.
func (d *MemoryDirectory) Lookup(namespace, pod string) (v4, v6 netip.Addr, ok bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	e, ok := d.pods[podKey{namespace, pod}]
	return e.v4, e.v6, ok
}

// Reverse implements Directory.
func (d *MemoryDirectory) Reverse(a netip.Addr) (namespace, pod string, ok bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	k, ok := d.rev[a]
	return k.namespace, k.pod, ok
}
