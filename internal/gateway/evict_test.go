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

// since is the start time the test webhook reports by default: after every pod of
// staleRig, so no pod counts as created after the webhook.
var since = epoch.Add(time.Hour)

// dig is a DigestFunc that reports a fixed digest and the start time since.
func dig(digest string) DigestFunc {
	return func(context.Context) (string, time.Time, error) { return digest, since, nil }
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
	r := staleRig(t, func(context.Context) (string, time.Time, error) { return answer, since, err })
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
	dg := digestOf(cfg)
	inNS := func(ns string) podOpt { return func(p *corev1.Pod) { p.Namespace = ns } }
	r := newRig(t, cfg,
		// Created before the webhook had the digest: legitimately stale.
		mkPod("old-stale", "10.42.1.7", 1, withAnn(annot.KeyInjected, "0000"), withController("ReplicaSet", "x"), inNS("other")),
		mkPod("bypassed", "10.42.1.6", 5, withAnn(annot.KeyInjected, "0000"), withController("ReplicaSet", "x"), inNS("vpn")),
		mkPod("older-in-vpn", "10.42.1.8", 1, withAnn(annot.KeyInjected, "0000"), withController("ReplicaSet", "x"), inNS("vpn")),
		mkPod("current", "10.42.1.5", 0, withAnn(annot.KeyInjected, dg), withController("ReplicaSet", "x"), inNS("vpn")),
	)
	r.a.deps.Digest = func(context.Context) (string, time.Time, error) { return dg, epoch.Add(3 * time.Minute), nil }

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

// The guard takes the time from the webhook and keeps no state of the gateway, so
// a restart of the gateway does not lift it. A webhook without a start time never
// causes an eviction.
func TestBypassGuardUsesTheWebhookTime(t *testing.T) {
	var reported time.Time
	r := staleRig(t, nil)
	r.a.deps.Digest = func(context.Context) (string, time.Time, error) { return r.a.digest, reported, nil }

	r.a.evictOne(r.ctx)
	if got := evictions(r); len(got) != 0 {
		t.Fatalf("evicted %v for a webhook without a start time", got)
	}

	// young-stale (5 min) is newer than the start, old-stale is not: the namespace is
	// skipped.
	reported = epoch.Add(4 * time.Minute)
	r.a.evictOne(r.ctx)
	if got := evictions(r); len(got) != 0 {
		t.Errorf("evicted %v in a namespace with a bypassed pod", got)
	}

	// A fresh gateway state reaches the same decision.
	r.a.bypassed = map[string]bool{}
	r.a.evictOne(r.ctx)
	if got := evictions(r); len(got) != 0 {
		t.Errorf("evicted %v after the gateway lost its state", got)
	}

	// A webhook restart after the young pod moves the start time past it, and the
	// stale pods are older than the digest again.
	reported = epoch.Add(10 * time.Minute)
	r.a.evictOne(r.ctx)
	if got := evictions(r); !reflect.DeepEqual(got, []string{"old-stale"}) {
		t.Errorf("evicted %v after a webhook restart", got)
	}
}

// A pod created within the margin before the webhook start counts as created after
// it, so the clock difference to the API server cannot cause an eviction loop.
func TestBypassGuardMargin(t *testing.T) {
	r := staleRig(t, nil)
	young := epoch.Add(5 * time.Minute)
	for _, tt := range []struct {
		name   string
		since  time.Time
		evicts bool
	}{
		{"webhook started a minute after the pod", young.Add(time.Minute), true},
		{"webhook started past the margin after the pod", young.Add(sinceMargin + time.Second), true},
		{"webhook started within the margin after the pod", young.Add(sinceMargin), false},
		{"webhook started a second after the pod", young.Add(time.Second), false},
		{"webhook started before the pod", young.Add(-time.Second), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r.cs.ClearActions()
			r.a.bypassed = map[string]bool{}
			r.a.deps.Digest = func(context.Context) (string, time.Time, error) { return r.a.digest, tt.since, nil }
			r.a.evictOne(r.ctx)
			if got := len(evictions(r)) > 0; got != tt.evicts {
				t.Errorf("evicted %v", evictions(r))
			}
		})
	}
}

func TestEvictionCarriesTheUIDPrecondition(t *testing.T) {
	r := staleRig(t, nil)
	r.a.deps.Digest = func(context.Context) (string, time.Time, error) { return r.a.digest, since, nil }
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
	r := staleRig(t, dig(""))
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
	r.a.deps.Digest = func(context.Context) (string, time.Time, error) { return r.a.digest, since, nil }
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
	var body atomic.Value
	body.Store(`{"digest":"abc123","since":"2026-11-28T10:00:00Z"}`)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != webhook.DigestPath || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if int(status.Load()) != http.StatusOK {
			http.Error(w, "no", int(status.Load()))
			return
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	f, err := NewDigestFunc(srv.URL, caPEM)
	if err != nil {
		t.Fatal(err)
	}
	if got, since, err := f(context.Background()); err != nil || got != "abc123" || !since.Equal(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("digest %q since %v, %v", got, since, err)
	}
	// A response without a start time yields a zero time.
	body.Store(`{"digest":"abc123"}`)
	if got, since, err := f(context.Background()); err != nil || got != "abc123" || !since.IsZero() {
		t.Errorf("digest %q since %v, %v", got, since, err)
	}
	body.Store(`{"digest":"abc123","since":"yesterday"}`)
	if _, _, err := f(context.Background()); err == nil {
		t.Error("an unparsable start time is accepted")
	}
	status.Store(http.StatusInternalServerError)
	if _, _, err := f(context.Background()); err == nil {
		t.Error("a 500 is not an error")
	}

	// Another CA does not verify the certificate.
	wrong := otherCA(t)
	f, _ = NewDigestFunc(srv.URL, wrong)
	status.Store(http.StatusOK)
	if _, _, err := f(context.Background()); err == nil {
		t.Error("the digest is read from a server the CA does not vouch for")
	}

	// The connection is TLS 1.3 only.
	srv13 := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv13.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv13.StartTLS()
	defer srv13.Close()
	f, _ = NewDigestFunc(srv13.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv13.Certificate().Raw}))
	if _, _, err := f(context.Background()); err == nil {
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
