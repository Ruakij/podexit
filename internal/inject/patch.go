// SPDX-License-Identifier: GPL-3.0-only

package inject

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"

	"github.com/Ruakij/podexit/internal/annot"
)

// Operation is one RFC 6902 operation.
type Operation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// Patch returns the RFC 6902 JSON patch that injects the sidecar into pod, a pod
// of namespace. The namespace is a parameter because an object in an admission
// request does not carry it on create.
//
// The patch is idempotent: it only contains what differs, so a pod that is
// already injected yields "[]", and the reinvocation of the webhook adds no second
// sidecar. A sidecar that sits behind another init container, or differs from the
// render, is moved or replaced. A dnsConfig, dnsPolicy or digest set by the pod
// author is overwritten, as a foreign nameserver would be a leak.
func Patch(c Config, pod *corev1.Pod, namespace string, clusterIPs []netip.Addr) ([]byte, error) {
	ann, err := check(c, pod, namespace, clusterIPs)
	if err != nil {
		return nil, err
	}
	ops := []Operation{}
	ops = append(ops, sidecarOps(c, pod, clusterIPs, ann)...)
	ops = append(ops, dnsOps(c, pod, namespace)...)
	ops = append(ops, annotationOps(c, pod, clusterIPs)...)
	return json.Marshal(ops)
}

func sidecarOps(c Config, pod *corev1.Pod, clusterIPs []netip.Addr, ann annot.Annotations) []Operation {
	want := Container(c, clusterIPs, ann)
	const base = "/spec/initContainers"
	ics := pod.Spec.InitContainers
	if len(ics) == 0 {
		return []Operation{{Op: "add", Path: base, Value: []corev1.Container{want}}}
	}
	at := -1
	for i, ic := range ics {
		if ic.Name == ContainerName {
			at = i
			break
		}
	}
	// LimitRanger adds resources between the webhook calls, and a sidecar without
	// them would make a LimitRange with a max reject the pod.
	if at >= 0 && len(want.Resources.Limits) == 0 && len(want.Resources.Requests) == 0 {
		want.Resources.Limits, want.Resources.Requests = ics[at].Resources.Limits, ics[at].Resources.Requests
	}
	switch {
	case at == 0:
		if sameContainer(ics[0], want) {
			return nil
		}
		return []Operation{{Op: "replace", Path: base + "/0", Value: want}}
	case at > 0:
		return []Operation{
			{Op: "remove", Path: base + "/" + strconv.Itoa(at)},
			{Op: "add", Path: base + "/0", Value: want},
		}
	default:
		return []Operation{{Op: "add", Path: base + "/0", Value: want}}
	}
}

// sameContainer compares have with the render, apart from what the API server
// adds on its own: defaults and the mount of the service account token. The pod
// author can write a sidecar as well, so anything else, a mount over the binary
// for one, could run code of the author with NET_ADMIN.
func sameContainer(have, want corev1.Container) bool {
	if have.TerminationMessagePath == corev1.TerminationMessagePathDefault {
		have.TerminationMessagePath = ""
	}
	if have.TerminationMessagePolicy == corev1.TerminationMessageReadFile {
		have.TerminationMessagePolicy = ""
	}
	have.ImagePullPolicy = ""
	have.VolumeMounts = slices.DeleteFunc(slices.Clone(have.VolumeMounts), isTokenMount)
	return equality.Semantic.DeepEqual(have, want)
}

// isTokenMount reports whether m is the mount the ServiceAccount admission plugin
// adds, whose volume name is random.
func isTokenMount(m corev1.VolumeMount) bool {
	return equality.Semantic.DeepEqual(m, corev1.VolumeMount{Name: m.Name, MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true})
}

func dnsOps(c Config, pod *corev1.Pod, namespace string) []Operation {
	var ops []Operation
	if pod.Spec.DNSPolicy != corev1.DNSNone {
		ops = append(ops, Operation{Op: "add", Path: "/spec/dnsPolicy", Value: corev1.DNSNone})
	}
	want := DNSConfig(c, namespace)
	if !equality.Semantic.DeepEqual(pod.Spec.DNSConfig, want) {
		ops = append(ops, Operation{Op: "add", Path: "/spec/dnsConfig", Value: want})
	}
	return ops
}

func annotationOps(c Config, pod *corev1.Pod, clusterIPs []netip.Addr) []Operation {
	want := map[string]string{
		annot.KeyInjected: c.PodDigest(clusterIPs),
		annot.KeyAdmitted: annot.Hash(pod.Annotations),
	}
	if pod.Annotations == nil {
		return []Operation{{Op: "add", Path: "/metadata/annotations", Value: want}}
	}
	var ops []Operation
	for _, k := range []string{annot.KeyInjected, annot.KeyAdmitted} {
		if pod.Annotations[k] != want[k] {
			ops = append(ops, Operation{Op: "add", Path: "/metadata/annotations/" + escapePointer(k), Value: want[k]})
		}
	}
	return ops
}
