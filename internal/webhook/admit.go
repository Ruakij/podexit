// SPDX-License-Identifier: GPL-3.0-only

package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/inject"
)

// maxBody is above the largest object the API server accepts (3 MiB), with room
// for the review envelope.
const maxBody = 4 << 20

// emptyPatch is what inject.Patch returns for a pod that is already current.
const emptyPatch = "[]"

// decision is the outcome of one admission, before it is wrapped in a review.
type decision struct {
	allowed bool
	// patch is the JSON patch, nil if the pod stays as it is.
	patch []byte
	// code and reason describe a denial.
	code   int32
	reason string
}

func deny(code int32, format string, args ...any) decision {
	return decision{code: code, reason: fmt.Sprintf(format, args...)}
}

func (s *server) mutate(w http.ResponseWriter, r *http.Request) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "reading the request: "+err.Error(), http.StatusBadRequest)
		return
	}
	var review admissionv1.AdmissionReview
	if err := json.Unmarshal(body, &review); err != nil {
		http.Error(w, "decoding the review: "+err.Error(), http.StatusBadRequest)
		return
	}
	req := review.Request
	if req == nil || req.UID == "" {
		http.Error(w, "the review has no request or no uid", http.StatusBadRequest)
		return
	}

	pod, d := s.decide(r.Context(), req)

	resp := &admissionv1.AdmissionResponse{UID: req.UID, Allowed: d.allowed}
	if d.allowed && d.patch != nil {
		pt := admissionv1.PatchTypeJSONPatch
		resp.Patch, resp.PatchType = d.patch, &pt
	}
	if !d.allowed {
		resp.Result = &metav1.Status{
			Status:  metav1.StatusFailure,
			Code:    d.code,
			Reason:  reasonFor(d.code),
			Message: d.reason,
		}
	}
	logAdmission(req, pod, d)

	out := admissionv1.AdmissionReview{
		TypeMeta: review.TypeMeta,
		Response: resp,
	}
	if out.APIVersion == "" {
		out.APIVersion, out.Kind = admissionv1.SchemeGroupVersion.String(), "AdmissionReview"
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		klog.ErrorS(err, "write admission response", "uid", req.UID)
	}
}

func reasonFor(code int32) metav1.StatusReason {
	switch code {
	case http.StatusForbidden:
		return metav1.StatusReasonForbidden
	case http.StatusUnprocessableEntity:
		return metav1.StatusReasonInvalid
	case http.StatusBadRequest:
		return metav1.StatusReasonBadRequest
	default:
		return metav1.StatusReasonInternalError
	}
}

// decide admits or rejects one request. The returned pod is nil if the object did
// not decode.
func (s *server) decide(ctx context.Context, req *admissionv1.AdmissionRequest) (*corev1.Pod, decision) {
	// The webhook is registered for pod creation only. Anything else is a
	// misconfigured registration, and fails loudly rather than skipping the pod.
	if req.Operation != admissionv1.Create || req.SubResource != "" ||
		req.Kind.Group != "" || req.Kind.Kind != "Pod" {
		return nil, deny(http.StatusBadRequest, "podexit only mutates the creation of pods, got %s of %s/%s %s",
			req.Operation, req.Kind.Group, req.Kind.Kind, req.SubResource)
	}
	var pod corev1.Pod
	if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
		return nil, deny(http.StatusBadRequest, "decoding the pod: %v", err)
	}
	// The namespaceSelector is the selection. A pod of another namespace is never
	// routed, so it stays as it is.
	if !s.namespaces[req.Namespace] {
		return &pod, decision{allowed: true}
	}
	if pod.Spec.HostNetwork {
		return &pod, deny(http.StatusForbidden,
			"pods with hostNetwork cannot be routed through the gateway, and namespace %s is routed", req.Namespace)
	}
	if msg := privilegedContainer(&pod); s.denyPrivileged && msg != "" {
		return &pod, deny(http.StatusForbidden,
			"%s, and namespace %s is routed: a container that can change the network of the pod can lift the leak lock of the sidecar", msg, req.Namespace)
	}
	if _, err := annot.Parse(pod.Annotations, s.inject.Addr); err != nil {
		return &pod, deny(http.StatusUnprocessableEntity, "invalid podexit annotations: %v", err)
	}
	ips, err := s.hooks.Resolve(ctx)
	if err != nil {
		// failurePolicy Fail keeps the pod out, as a sidecar without the gateway
		// address cannot work. The author sees this message and retries.
		return &pod, deny(http.StatusServiceUnavailable, "the gateway Service %s does not resolve, so the pod cannot be routed: %v", s.inject.Shared.GatewayService, err)
	}
	if s.hooks.Observe != nil {
		s.hooks.Observe(s.inject.PodDigest(ips))
	}
	patch, err := inject.Patch(s.inject, &pod, req.Namespace, ips)
	if err != nil {
		return &pod, deny(http.StatusInternalServerError, "rendering the injection: %v", err)
	}
	if string(patch) == emptyPatch {
		patch = nil
	}
	return &pod, decision{allowed: true, patch: patch}
}

// privilegedContainer describes the first container of a routed pod that is
// privileged or adds a capability that rewrites the network stack, or returns "".
// Such a container can remove the leak lock of the sidecar. With a shared process
// namespace, SYS_PTRACE reaches the sidecar as well, which holds NET_ADMIN. The
// webhook replaces an init container named like the sidecar, so that one is not
// checked.
func privilegedContainer(pod *corev1.Pod) string {
	shared := pod.Spec.ShareProcessNamespace != nil && *pod.Spec.ShareProcessNamespace
	check := func(kind string, c *corev1.Container) string {
		sc := c.SecurityContext
		if sc == nil {
			return ""
		}
		if sc.Privileged != nil && *sc.Privileged {
			return fmt.Sprintf("%s %q is privileged", kind, c.Name)
		}
		if sc.Capabilities != nil {
			for _, cp := range sc.Capabilities.Add {
				// The runtime accepts the name with or without CAP_ in any case.
				// ALL includes every capability.
				switch strings.TrimPrefix(strings.ToUpper(string(cp)), "CAP_") {
				case "NET_ADMIN", "SYS_ADMIN", "ALL":
					return fmt.Sprintf("%s %q adds the capability %s", kind, c.Name, cp)
				case "SYS_PTRACE":
					if shared {
						return fmt.Sprintf("%s %q adds the capability %s in a pod with shareProcessNamespace", kind, c.Name, cp)
					}
				}
			}
		}
		return ""
	}
	for i := range pod.Spec.InitContainers {
		c := &pod.Spec.InitContainers[i]
		if c.Name == inject.ContainerName {
			continue
		}
		if m := check("init container", c); m != "" {
			return m
		}
	}
	for i := range pod.Spec.Containers {
		if m := check("container", &pod.Spec.Containers[i]); m != "" {
			return m
		}
	}
	for i := range pod.Spec.EphemeralContainers {
		if m := check("ephemeral container", (*corev1.Container)(&pod.Spec.EphemeralContainers[i].EphemeralContainerCommon)); m != "" {
			return m
		}
	}
	return ""
}

func logAdmission(req *admissionv1.AdmissionRequest, pod *corev1.Pod, d decision) {
	kv := []any{
		"namespace", req.Namespace,
		"uid", req.UID,
		"allowed", d.allowed,
		"patched", d.patch != nil,
		"dryRun", req.DryRun != nil && *req.DryRun,
	}
	if pod != nil {
		kv = append(kv, "generateName", pod.GenerateName, "name", pod.Name)
	} else {
		kv = append(kv, "name", req.Name)
	}
	if d.allowed {
		klog.InfoS("admission", kv...)
		return
	}
	kv = append(kv, "reason", d.reason)
	klog.InfoS("admission denied", kv...)
}
