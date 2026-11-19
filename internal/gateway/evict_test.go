// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	clienttesting "k8s.io/client-go/testing"

	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/webhook"
)

// evictions returns the pods the fake API server was asked to evict.
func evictions(r *rig) []string {
	var out []string
	for _, a := range r.cs.Actions() {
		if a.Matches("create", "pods") && a.GetSubresource() == "eviction" {
			out = append(out, a.(clienttesting.CreateAction).GetObject().(interface{ GetName() string }).GetName())
		}
	}
	return out
}

func staleRig(t *testing.T, digest DigestFunc, extra ...string) *rig {
	cfg := testConfig(t, extra...)
	dig := digestOf(cfg)
	r := newRig(t, cfg,
		mkPod("current", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig), withController("ReplicaSet", "x")),
		mkPod("young-stale", "10.42.1.6", 5, withAnn(annot.KeyInjected, "0000"), withController("ReplicaSet", "x")),
		mkPod("old-stale", "10.42.1.7", 1, withAnn(annot.KeyInjected, "0000"), withController("ReplicaSet", "x")),
		mkPod("no-sidecar", "10.42.1.8", 3, noSidecar, withController("ReplicaSet", "x")),
		mkPod("orphan", "10.42.1.9", 0, withAnn(annot.KeyInjected, "0000")),
	)
	r.a.deps.Digest = digest
	return r
}

func TestEvictsOnlyWhenTheWebhookAgrees(t *testing.T) {
	var answer string
	var err error
	r := staleRig(t, func(context.Context) (string, error) { return answer, err })
	own := r.a.digest

	// The webhook is down, still renders the old sidecar or answers nothing.
	for _, tt := range []struct {
		name   string
		answer string
		err    error
	}{
		{"webhook down", "", errors.New("connection refused")},
		{"webhook with an old digest", "0000", nil},
		{"webhook with an empty digest", "", nil},
	} {
		answer, err = tt.answer, tt.err
		r.a.evictOne(r.ctx)
		if got := evictions(r); len(got) != 0 {
			t.Fatalf("%s: evicted %v", tt.name, got)
		}
	}

	answer, err = own, nil
	r.a.evictOne(r.ctx)
	// The oldest stale pod with a controller goes first, one per call.
	if got := evictions(r); !reflect.DeepEqual(got, []string{"old-stale"}) {
		t.Errorf("evicted %v", got)
	}
}

// A stale pod created after the webhook rendered the current digest was not
// mutated, so admission does not reach it. Evicting it only recreates it stale.
func TestNoEvictionInANamespaceThatBypassesAdmission(t *testing.T) {
	cfg := testConfig(t, "-routed-namespaces=vpn,other")
	dig := digestOf(cfg)
	inNS := func(ns string) podOpt { return func(p *corev1.Pod) { p.Namespace = ns } }
	r := newRig(t, cfg,
		// Created before the webhook had the digest: legitimately stale.
		mkPod("old-stale", "10.42.1.7", 1, withAnn(annot.KeyInjected, "0000"), withController("ReplicaSet", "x"), inNS("other")),
		mkPod("bypassed", "10.42.1.6", 5, withAnn(annot.KeyInjected, "0000"), withController("ReplicaSet", "x"), inNS("vpn")),
		mkPod("older-in-vpn", "10.42.1.8", 1, withAnn(annot.KeyInjected, "0000"), withController("ReplicaSet", "x"), inNS("vpn")),
		mkPod("current", "10.42.1.5", 0, withAnn(annot.KeyInjected, dig), withController("ReplicaSet", "x"), inNS("vpn")),
	)
	r.a.deps.Digest = func(context.Context) (string, error) { return dig, nil }
	r.a.now = func() time.Time { return epoch.Add(3 * time.Minute) }

	r.a.evictOne(r.ctx)
	r.a.evictOne(r.ctx)
	// The namespace "other" is fine, the namespace "vpn" is skipped as a whole,
	// even for the stale pod that is older than the digest.
	if got := evictions(r); !reflect.DeepEqual(got, []string{"old-stale", "old-stale"}) {
		t.Errorf("evicted %v", got)
	}
	if !r.a.bypassed["vpn"] || r.a.bypassed["other"] {
		t.Errorf("bypassed %v", r.a.bypassed)
	}
}

// The digest time restarts when the webhook leaves the digest, so a webhook that
// returns with it has to be seen again before a pod counts as bypassed.
func TestBypassGuardNeedsTheWebhookOnTheCurrentDigest(t *testing.T) {
	var answer string
	r := staleRig(t, func(context.Context) (string, error) { return answer, nil })
	now := epoch.Add(3 * time.Minute)
	r.a.now = func() time.Time { return now }

	answer = "0000"
	r.a.evictOne(r.ctx)
	if !r.a.digestSince.IsZero() || len(evictions(r)) != 0 {
		t.Fatalf("since %v evictions %v with an old webhook", r.a.digestSince, evictions(r))
	}
	answer = r.a.digest
	r.a.evictOne(r.ctx)
	if !r.a.digestSince.Equal(now) {
		t.Errorf("since %v, want %v", r.a.digestSince, now)
	}
	// young-stale (5 min) is newer than the digest, old-stale is not: the namespace is
	// skipped.
	if got := evictions(r); len(got) != 0 {
		t.Errorf("evicted %v in a namespace with a bypassed pod", got)
	}
	// Later evictions keep the first time, not the latest.
	now = now.Add(time.Hour)
	r.a.evictOne(r.ctx)
	if !r.a.digestSince.Equal(epoch.Add(3 * time.Minute)) {
		t.Errorf("since moved to %v", r.a.digestSince)
	}
}

func TestEvictionCarriesTheUIDPrecondition(t *testing.T) {
	r := staleRig(t, func(context.Context) (string, error) { return "", nil })
	r.a.deps.Digest = func(context.Context) (string, error) { return r.a.digest, nil }
	r.a.evictOne(r.ctx)
	for _, a := range r.cs.Actions() {
		if a.Matches("create", "pods") && a.GetSubresource() == "eviction" {
			ev := a.(clienttesting.CreateAction).GetObject().(*policyv1.Eviction)
			pre := ev.DeleteOptions.Preconditions
			if pre == nil || pre.UID == nil || *pre.UID != "uid-old-stale" {
				t.Errorf("the eviction has no UID precondition: %+v", ev.DeleteOptions)
			}
			return
		}
	}
	t.Fatal("no eviction")
}

func TestStaleWithoutControllerOnlyGetsAnEvent(t *testing.T) {
	r := staleRig(t, func(context.Context) (string, error) { return "", nil })
	r.reconcile(t)
	if got := r.events.reasons("vpn/orphan"); !reflect.DeepEqual(got, []string{"StaleSidecar"}) {
		t.Errorf("events of the orphan: %v", got)
	}
	if got := r.events.reasons("vpn/old-stale"); len(got) != 0 {
		t.Errorf("a stale pod that is evicted needs no event: %v", got)
	}
}

func TestEvictionOffGivesEventsForEveryStalePod(t *testing.T) {
	r := staleRig(t, nil, "-evict-stale=false")
	r.reconcile(t)
	for _, p := range []string{"vpn/old-stale", "vpn/young-stale", "vpn/orphan", "vpn/no-sidecar"} {
		if got := r.events.reasons(p); !reflect.DeepEqual(got, []string{"StaleSidecar"}) {
			t.Errorf("events of %s: %v", p, got)
		}
	}
	if got := r.events.reasons("vpn/current"); len(got) != 0 {
		t.Errorf("events of the current pod: %v", got)
	}
}

func TestEvictLoopEvictsOnePerInterval(t *testing.T) {
	cfg := testConfig(t, "-evict-interval=50ms")
	r := staleRig(t, nil, "-evict-interval=50ms")
	_ = cfg
	r.a.deps.Digest = func(context.Context) (string, error) { return r.a.digest, nil }
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { r.a.evictLoop(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(evictions(r)) < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	got := evictions(r)
	if len(got) < 2 || got[0] != "old-stale" {
		t.Errorf("evictions %v", got)
	}
}

func TestDigestFunc(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != webhook.DigestPath || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if int(status.Load()) != http.StatusOK {
			http.Error(w, "no", int(status.Load()))
			return
		}
		_, _ = w.Write([]byte(`{"digest":"abc123"}`))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	f, err := NewDigestFunc(srv.URL, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f(context.Background()); err != nil || got != "abc123" {
		t.Errorf("digest %q, %v", got, err)
	}
	status.Store(http.StatusInternalServerError)
	if _, err := f(context.Background()); err == nil {
		t.Error("a 500 is not an error")
	}

	// Another CA does not verify the certificate.
	wrong := otherCA(t)
	f, _ = NewDigestFunc(srv.URL, wrong)
	status.Store(http.StatusOK)
	if _, err := f(context.Background()); err == nil {
		t.Error("the digest is read from a server the CA does not vouch for")
	}

	// The connection is TLS 1.3 only.
	srv13 := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv13.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv13.StartTLS()
	defer srv13.Close()
	f, _ = NewDigestFunc(srv13.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv13.Certificate().Raw}))
	if _, err := f(context.Background()); err == nil {
		t.Error("a TLS 1.2 server is accepted")
	}

	if _, err := NewDigestFunc(srv.URL, []byte("not pem")); err == nil {
		t.Error("a CA without a certificate is accepted")
	}
}

// otherCA returns a self-signed CA certificate that signed nothing.
func otherCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
