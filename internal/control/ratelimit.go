// SPDX-License-Identifier: GPL-3.0-only

package control

import (
	"net/netip"
	"sync"
	"time"
)

// Defaults of the per-source limit. A client sends a hello per retry and an echo
// every 10 s per family, so this leaves ample room.
const (
	DefaultRate       = 10.0
	DefaultBurst      = 20
	DefaultMaxSources = 65536
)

// limiter is a token bucket per source address. A bucket that is full again is
// the same as no bucket, so idle sources are dropped from the map whenever it
// reaches its size limit.
type limiter struct {
	rate, burst float64
	max         int
	now         func() time.Time

	mu        sync.Mutex
	buckets   map[netip.Addr]*bucket
	lastPurge time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(rate float64, burst, maxSources int, now func() time.Time) *limiter {
	return &limiter{rate: rate, burst: float64(burst), max: maxSources, now: now, buckets: make(map[netip.Addr]*bucket)}
}

// allow takes one token of src. It returns false when src has none left, or when
// the map is full of busy sources and src is new, so memory stays bounded.
func (l *limiter) allow(src netip.Addr) bool {
	t := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[src]
	if !ok {
		if len(l.buckets) >= l.max {
			l.purge(t)
			if len(l.buckets) >= l.max {
				return false
			}
		}
		l.buckets[src] = &bucket{tokens: l.burst - 1, last: t}
		return true
	}
	b.tokens += t.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = t
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// purge drops the buckets that have refilled completely. It runs at most once a
// second, so a flood of new sources cannot make every packet scan the map.
func (l *limiter) purge(t time.Time) {
	if t.Sub(l.lastPurge) < time.Second {
		return
	}
	l.lastPurge = t
	for a, b := range l.buckets {
		if b.tokens+t.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, a)
		}
	}
}
