// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/webhook"
)

// DigestFunc returns the digest the webhook renders now.
type DigestFunc func(ctx context.Context) (string, error)

const (
	digestTimeout  = 5 * time.Second
	maxDigestBytes = 4096
)

// NewDigestFunc returns the client of GET /v1/digest on the webhook at baseURL. It
// speaks TLS 1.3 only and trusts nothing but the CA in caPEM.
func NewDigestFunc(baseURL string, caPEM []byte) (DigestFunc, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the webhook CA holds no PEM certificate")
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	u = u.JoinPath(webhook.DigestPath)
	client := &http.Client{
		Timeout: digestTimeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool},
			DisableKeepAlives: true,
			Proxy:             nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("webhook answered %s", resp.Status)
		}
		var body webhook.DigestResponse
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxDigestBytes)).Decode(&body); err != nil {
			return "", fmt.Errorf("webhook digest: %w", err)
		}
		return body.Digest, nil
	}, nil
}

// stalePods returns the live pods whose digest differs from own, oldest first. That
// includes pods without a sidecar, created before the namespace was routed.
func stalePods(pods []*corev1.Pod, own string) []*corev1.Pod {
	var out []*corev1.Pod
	for _, p := range pods {
		if live(p) && p.Annotations[annot.KeyInjected] != own {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			return a.CreationTimestamp.Before(&b.CreationTimestamp)
		}
		return podKey(a) < podKey(b)
	})
	return out
}

// hasController reports whether a controller recreates the pod after an eviction.
func hasController(p *corev1.Pod) bool { return metav1.GetControllerOf(p) != nil }

// staleProblems are the warning events of the stale pods that are not evicted: the
// ones without a controller, which would be gone for good, and all of them while
// eviction is off.
func staleProblems(stale []*corev1.Pod, evict bool) []Problem {
	var out []Problem
	for _, p := range stale {
		switch {
		case !hasController(p):
			out = append(out, Problem{p, "StaleSidecar", "the pod has no controller, so it is not evicted: delete it by hand to get the current podexit sidecar"})
		case !evict:
			out = append(out, Problem{p, "StaleSidecar", "the pod has an outdated podexit sidecar and eviction is off: delete it to get the current one"})
		}
	}
	return out
}

// evictLoop evicts one stale pod per interval until ctx ends. Only a webhook that
// answered with the digest the gateway computes may cause an eviction, so a webhook
// that still renders the old sidecar cannot start an eviction loop.
func (a *Agent) evictLoop(ctx context.Context) {
	t := time.NewTicker(a.cfg.Flags.EvictInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.evictOne(ctx)
		}
	}
}

// evictOne evicts the oldest stale pod with a controller, if there is one and the
// webhook agrees on the digest.
//
// A pod that is stale although it was created after the webhook rendered the
// current digest did not pass through the webhook: its namespace or the pod is
// outside the webhook configuration. Evicting it only recreates it as stale, so
// the namespace is skipped until its stale pods are older than the digest.
func (a *Agent) evictOne(ctx context.Context) {
	pods, err := a.watch.list()
	if err != nil {
		klog.ErrorS(err, "list pods for the stale check")
		return
	}
	got, err := a.deps.Digest(ctx)
	switch {
	case err != nil:
		klog.InfoS("webhook digest unavailable, no eviction", "err", err)
		return
	case got == "":
		klog.InfoS("webhook returned no digest, no eviction")
		a.digestSince = time.Time{}
		return
	case got != a.digest:
		klog.InfoS("webhook digest differs from the gateway digest, no eviction", "webhook", got, "gateway", a.digest)
		a.digestSince = time.Time{}
		return
	}
	if a.digestSince.IsZero() {
		a.digestSince = a.now()
	}

	stale := stalePods(pods, a.digest)
	skip := a.noteBypassed(stale)
	var victim *corev1.Pod
	for _, p := range stale {
		if hasController(p) && !skip[p.Namespace] {
			victim = p
			break
		}
	}
	if victim == nil {
		return
	}
	ev := &policyv1.Eviction{
		ObjectMeta:    metav1.ObjectMeta{Namespace: victim.Namespace, Name: victim.Name},
		DeleteOptions: &metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &victim.UID}},
	}
	if err := a.deps.Clientset.CoreV1().Pods(victim.Namespace).EvictV1(ctx, ev); err != nil {
		klog.InfoS("eviction of a stale pod refused, retrying later", "pod", klog.KObj(victim), "err", err)
		return
	}
	klog.InfoS("evicted a pod with a stale sidecar", "pod", klog.KObj(victim), "digest", victim.Annotations[annot.KeyInjected])
}

// noteBypassed returns the namespaces that hold a stale pod created after the
// webhook first rendered the current digest, and logs each change of that state
// once per namespace. The creation time has second resolution, so the comparison
// rounds the digest time down.
func (a *Agent) noteBypassed(stale []*corev1.Pod) map[string]bool {
	since := a.digestSince.Truncate(time.Second)
	now := map[string]bool{}
	example := map[string]*corev1.Pod{}
	for _, p := range stale {
		if !p.CreationTimestamp.Time.Before(since) {
			now[p.Namespace] = true
			if example[p.Namespace] == nil {
				example[p.Namespace] = p
			}
		}
	}
	for ns, p := range example {
		if !a.bypassed[ns] {
			klog.ErrorS(nil, "a pod created after the webhook got the current digest has a stale sidecar, so admission does not reach the webhook in this namespace: no eviction there until the webhook configuration covers the namespace",
				"namespace", ns, "pod", klog.KObj(p), "digestSince", a.digestSince)
		}
	}
	for ns := range a.bypassed {
		if !now[ns] {
			klog.InfoS("the stale pods of the namespace are older than the webhook digest again, eviction resumes", "namespace", ns)
		}
	}
	a.bypassed = now
	return now
}
