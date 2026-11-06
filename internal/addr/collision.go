// SPDX-License-Identifier: GPL-3.0-only

package addr

import "time"

// Candidate is a pod that claims a tunnel address. Two candidates for one address
// are a collision: a static address set on a Deployment template, or an IPv6 hash
// collision.
type Candidate struct {
	// Key identifies the pod for the caller, for example "namespace/name".
	Key string
	// Created is the pod creationTimestamp.
	Created time.Time
	// UID is the pod UID, the tie breaker.
	UID string
}

// Older reports whether a beats b: the earlier creation time wins, the lower UID
// breaks a tie.
func Older(a, b Candidate) bool {
	if !a.Created.Equal(b.Created) {
		return a.Created.Before(b.Created)
	}
	return a.UID < b.UID
}

// Winner returns the index of the candidate that keeps the address, -1 for an
// empty list. The others get no peer and a warning event.
func Winner(cands []Candidate) int {
	w := -1
	for i, c := range cands {
		if w < 0 || Older(c, cands[w]) {
			w = i
		}
	}
	return w
}
