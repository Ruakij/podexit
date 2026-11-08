// SPDX-License-Identifier: GPL-3.0-only

package annot

import (
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Scope is how far peer traffic through the tunnel reaches.
type Scope string

const (
	ScopeNone      Scope = "none"
	ScopeWorkload  Scope = "workload"
	ScopeNamespace Scope = "namespace"
	ScopeCluster   Scope = "cluster"
)

// ParseScope parses none, workload, namespace or cluster.
func ParseScope(s string) (Scope, error) {
	switch sc := Scope(s); sc {
	case ScopeNone, ScopeWorkload, ScopeNamespace, ScopeCluster:
		return sc, nil
	}
	return "", fmt.Errorf("invalid peer scope %q, want none, workload, namespace or cluster", s)
}

// rank orders the scopes from narrow to wide.
func (s Scope) rank() int {
	switch s {
	case ScopeWorkload:
		return 1
	case ScopeNamespace:
		return 2
	case ScopeCluster:
		return 3
	}
	return 0
}

// WiderThan reports whether s reaches further than o.
func (s Scope) WiderThan(o Scope) bool { return s.rank() > o.rank() }

// Narrower returns the narrower of s and o.
func (s Scope) Narrower(o Scope) Scope {
	if s.WiderThan(o) {
		return o
	}
	return s
}

// PeerEntry names a workload or a pod that may reach this pod through the tunnel.
type PeerEntry struct {
	Namespace string
	// Name is a workload name (Deployment, StatefulSet, ...) or a pod name.
	Name string
}

func (e PeerEntry) String() string { return e.Namespace + "/" + e.Name }

// Matches reports whether pod is the named pod or belongs to the named workload.
func (e PeerEntry) Matches(pod *corev1.Pod) bool {
	if e.Namespace != pod.Namespace {
		return false
	}
	if e.Name == pod.Name {
		return true
	}
	w, ok := WorkloadOf(pod)
	return ok && w.Name == e.Name
}

// Peers is the value of the peers annotation: a scope or a list of entries, never
// both. The zero value stands for an absent annotation, which means the gateway
// -peer-traffic scope applies.
type Peers struct {
	Scope   Scope
	Entries []PeerEntry
}

// IsZero reports whether the annotation was absent.
func (p Peers) IsZero() bool { return p.Scope == "" && len(p.Entries) == 0 }

// ParsePeers parses "workload" or "vpn/sonarr,vpn/radarr-0".
func ParsePeers(s string) (Peers, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Peers{}, errors.New("empty peers value")
	}
	if !strings.Contains(s, "/") {
		sc, err := ParseScope(s)
		if err != nil {
			return Peers{}, err
		}
		return Peers{Scope: sc}, nil
	}
	var (
		out  Peers
		errs []error
	)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		ns, name, ok := strings.Cut(part, "/")
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("peer entry %q: a scope cannot be mixed with entries, want <namespace>/<name>", part))
		case len(validation.IsDNS1123Label(ns)) > 0:
			errs = append(errs, fmt.Errorf("peer entry %q: invalid namespace", part))
		case len(validation.IsDNS1123Subdomain(name)) > 0:
			errs = append(errs, fmt.Errorf("peer entry %q: invalid name", part))
		default:
			out.Entries = append(out.Entries, PeerEntry{Namespace: ns, Name: name})
		}
	}
	if len(errs) > 0 {
		return Peers{}, errors.Join(errs...)
	}
	return out, nil
}

// Workload is the controller that owns a pod.
type Workload struct {
	Kind      string
	Namespace string
	Name      string
}

func (w Workload) String() string { return w.Kind + " " + w.Namespace + "/" + w.Name }

// templateHashLabel is set by the Deployment controller on the pods of a
// ReplicaSet and is the suffix of the ReplicaSet name.
const templateHashLabel = "pod-template-hash"

// WorkloadOf returns the workload of pod: its controller owner reference. A
// ReplicaSet created by a Deployment maps to the Deployment, found by cutting the
// pod-template-hash label off the ReplicaSet name. All pods of a rollout are then
// one workload without any read of the ReplicaSet. It reports false for a pod
// without a controller.
func WorkloadOf(pod *corev1.Pod) (Workload, bool) {
	ref := metav1.GetControllerOf(pod)
	if ref == nil {
		return Workload{}, false
	}
	w := Workload{Kind: ref.Kind, Namespace: pod.Namespace, Name: ref.Name}
	if ref.Kind == "ReplicaSet" {
		if hash := pod.Labels[templateHashLabel]; hash != "" {
			if name, ok := strings.CutSuffix(ref.Name, "-"+hash); ok && name != "" {
				w.Kind, w.Name = "Deployment", name
			}
		}
	}
	return w, true
}

// SameWorkload reports whether a and b have the same workload. Pods without a
// controller are never in a workload together.
func SameWorkload(a, b *corev1.Pod) bool {
	wa, ok := WorkloadOf(a)
	if !ok {
		return false
	}
	wb, ok := WorkloadOf(b)
	return ok && wa == wb
}
