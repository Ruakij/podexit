// SPDX-License-Identifier: GPL-3.0-only

package certs

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	ns         = "podexit"
	secretName = "podexit-controller-tls"
	cfgName    = "podexit-controller-podexit"
)

func webhookConfig(caBundles ...string) *admissionv1.MutatingWebhookConfiguration {
	c := &admissionv1.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: cfgName}}
	for i, ca := range caBundles {
		c.Webhooks = append(c.Webhooks, admissionv1.MutatingWebhook{
			Name:         "w" + string(rune('0'+i)),
			ClientConfig: admissionv1.WebhookClientConfig{CABundle: []byte(ca)},
		})
	}
	return c
}

// chartSecret is the Secret as the chart renders it: labelled, without data.
func chartSecret() *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: ns, Labels: map[string]string{managedByKey: managedBy}},
		Type:       corev1.SecretTypeOpaque,
	}
}

// newClient returns a cluster with the Secret of the chart and objs. Updates of
// Secrets are optimistic as in the API server: one that carries an old
// resourceVersion fails with Conflict.
func newClient(objs ...runtime.Object) *fake.Clientset {
	cs := fake.NewSimpleClientset(append(objs, chartSecret())...)
	gvr := corev1.SchemeGroupVersion.WithResource("secrets")
	cs.PrependReactor("update", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		// The reactor runs under the lock of the clientset, so the check and the write
		// do not interleave and it reads the tracker.
		in := a.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).DeepCopy()
		obj, err := cs.Tracker().Get(gvr, in.Namespace, in.Name)
		if err != nil {
			return true, nil, err
		}
		cur := obj.(*corev1.Secret)
		if in.ResourceVersion != cur.ResourceVersion {
			return true, nil, apierrors.NewConflict(gvr.GroupResource(), in.Name, errors.New("the object has been modified"))
		}
		n, _ := strconv.Atoi(cur.ResourceVersion)
		in.ResourceVersion = strconv.Itoa(n + 1)
		if err := cs.Tracker().Update(gvr, in, in.Namespace); err != nil {
			return true, nil, err
		}
		return true, in, nil
	})
	return cs
}

func newManager(cs *fake.Clientset, now time.Time) *Manager {
	return &Manager{Client: cs, Namespace: ns, SecretName: secretName, DNSNames: names,
		WebhookConfigs: []string{cfgName}, Interval: time.Minute, Now: func() time.Time { return now }}
}

func getSecret(t *testing.T, cs *fake.Clientset) *corev1.Secret {
	t.Helper()
	s, err := cs.CoreV1().Secrets(ns).Get(context.Background(), secretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func actions(cs *fake.Clientset, verb, resource string) int {
	n := 0
	for _, a := range cs.Actions() {
		if a.Matches(verb, resource) {
			n++
		}
	}
	return n
}

func TestSyncCreatesSecretAndPatchesCABundle(t *testing.T) {
	cs := newClient(webhookConfig("", "stale"))
	m := newManager(cs, t0)
	if m.Certificate() != nil {
		t.Fatal("certificate before the first sync")
	}
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := getSecret(t, cs)
	if s.Type != corev1.SecretTypeOpaque || s.Labels[managedByKey] != managedBy {
		t.Errorf("type %s, labels %v: the Secret of the chart changed", s.Type, s.Labels)
	}
	for _, k := range []string{"tls.crt", "tls.key", "ca.crt", "ca.key"} {
		if len(s.Data[k]) == 0 {
			t.Errorf("key %s is empty", k)
		}
	}
	cfg, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), cfgName, metav1.GetOptions{})
	for _, w := range cfg.Webhooks {
		if string(w.ClientConfig.CABundle) != string(s.Data["ca.crt"]) {
			t.Errorf("webhook %s has caBundle %q", w.Name, w.ClientConfig.CABundle)
		}
	}
	got := m.Certificate()
	if got == nil {
		t.Fatal("no certificate after the sync")
	}
	b := bundleOf(s)
	verify(t, b, t0)
	want, _ := b.Certificate()
	if !sameCert(got, want) {
		t.Error("the loaded certificate is not the one of the Secret")
	}
}

func TestSyncIsIdempotent(t *testing.T) {
	cs := newClient(webhookConfig(""))
	m := newManager(cs, t0)
	for range 3 {
		if err := m.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := actions(cs, "create", "secrets"); n != 0 {
		t.Errorf("%d creates", n)
	}
	if n := actions(cs, "update", "secrets"); n != 1 {
		t.Errorf("%d updates, want the first fill only", n)
	}
	if n := actions(cs, "patch", "mutatingwebhookconfigurations"); n != 1 {
		t.Errorf("%d patches", n)
	}
}

func TestSyncWritesBackAnOverwrittenCABundle(t *testing.T) {
	cs := newClient(webhookConfig(""))
	m := newManager(cs, t0)
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	api := cs.AdmissionregistrationV1().MutatingWebhookConfigurations()
	cfg, _ := api.Get(context.Background(), cfgName, metav1.GetOptions{})
	cfg.Webhooks[0].ClientConfig.CABundle = nil
	if _, err := api.Update(context.Background(), cfg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg, _ = api.Get(context.Background(), cfgName, metav1.GetOptions{})
	if string(cfg.Webhooks[0].ClientConfig.CABundle) != string(getSecret(t, cs).Data["ca.crt"]) {
		t.Error("the caBundle was not written back")
	}
}

func TestSyncRenewsDueCertificate(t *testing.T) {
	cs := newClient(webhookConfig(""))
	if err := newManager(cs, t0).Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := getSecret(t, cs)
	at := t0.Add(CertValidity*2/3 + time.Hour)
	m := newManager(cs, at)
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	after := getSecret(t, cs)
	if string(after.Data["tls.crt"]) == string(before.Data["tls.crt"]) {
		t.Error("the serving certificate was not renewed")
	}
	if string(after.Data["ca.crt"]) != string(before.Data["ca.crt"]) {
		t.Error("the CA changed with the serving certificate")
	}
	verify(t, bundleOf(after), at)
	want, _ := bundleOf(after).Certificate()
	if !sameCert(m.Certificate(), want) {
		t.Error("the renewed certificate is not served")
	}
	cfg, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), cfgName, metav1.GetOptions{})
	if string(cfg.Webhooks[0].ClientConfig.CABundle) != string(after.Data["ca.crt"]) {
		t.Error("caBundle does not follow the Secret")
	}
}

// Another replica renews between this one reading the Secret and updating it.
func TestSyncUpdateConflict(t *testing.T) {
	cs := newClient(webhookConfig(""))
	if err := newManager(cs, t0).Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(CertValidity*2/3 + time.Hour)
	var once sync.Once
	var winner *Bundle
	cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		var err error
		once.Do(func() {
			// The reactor runs under the lock of the clientset, so it reads the tracker.
			obj, _ := cs.Tracker().Get(corev1.SchemeGroupVersion.WithResource("secrets"), ns, secretName)
			cur := obj.(*corev1.Secret).DeepCopy()
			winner, _ = Reconcile(bundleOf(cur), names, nil, at, time.Minute)
			fill(cur, winner)
			_ = cs.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), cur, ns)
			err = apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, secretName, errors.New("the object has been modified"))
		})
		return err != nil, nil, err
	})
	m := newManager(cs, at)
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if winner == nil {
		t.Fatal("the race did not run")
	}
	if string(getSecret(t, cs).Data["tls.crt"]) != string(winner.CertPEM) {
		t.Error("the certificate of the winner was replaced")
	}
	if n := actions(cs, "update", "secrets"); n != 2 {
		t.Errorf("%d updates, want the first fill and the one lost attempt, the retry reads the renewed Secret and stops", n)
	}
	want, _ := winner.Certificate()
	if !sameCert(m.Certificate(), want) {
		t.Error("this replica does not serve the certificate of the winner")
	}
}

func TestSyncGivesUpAfterRepeatedConflicts(t *testing.T) {
	cs := newClient(webhookConfig(""))
	if err := newManager(cs, t0).Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	cs.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, secretName, errors.New("busy"))
	})
	m := newManager(cs, t0.Add(CertValidity*2/3+time.Hour))
	if err := m.Sync(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if n := actions(cs, "update", "secrets"); n != 1+maxAttempts {
		t.Errorf("%d updates, want the first fill and %d attempts", n, maxAttempts)
	}
}

// Replicas that start together end with one Secret and serve one certificate.
func TestSyncConcurrentReplicas(t *testing.T) {
	cs := newClient(webhookConfig(""))
	ms := make([]*Manager, 4)
	var wg sync.WaitGroup
	for i := range ms {
		ms[i] = newManager(cs, t0)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ms[i].Sync(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	want, _ := bundleOf(getSecret(t, cs)).Certificate()
	for i, m := range ms {
		if m.Certificate() == nil || !sameCert(m.Certificate(), want) {
			t.Errorf("replica %d serves another certificate", i)
		}
	}
}

// Without the webhook configuration the issuer is in no caBundle, so the replica
// serves nothing and is not ready, but it keeps the Secret.
func TestSyncMissingWebhookConfigServes(t *testing.T) {
	cs := newClient()
	m := newManager(cs, t0)
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.Certificate() == nil {
		t.Error("not serving: the API server calls no webhook through a missing configuration")
	}
}

// A replica that cannot patch serves the certificate whose issuer the caBundle holds
// already and keeps serving the old one when a new one is not trusted.
func TestSyncServesOnlyTrustedCertificates(t *testing.T) {
	cs := newClient(webhookConfig(""))
	first := newManager(cs, t0)
	if err := first.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	cs.PrependReactor("patch", "mutatingwebhookconfigurations", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("forbidden")
	})
	// A restarted replica finds its issuer in the caBundle.
	restarted := newManager(cs, t0.Add(time.Hour))
	if err := restarted.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if restarted.Certificate() == nil {
		t.Fatal("not serving although the caBundle holds the issuer")
	}
	// The leaf is renewed. Its issuer is the same, so it is trusted as well.
	at := t0.Add(CertValidity*2/3 + time.Hour)
	renewing := newManager(cs, at)
	if err := renewing.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The caBundle loses the issuer and the Secret renews, so nothing new is served.
	api := cs.AdmissionregistrationV1().MutatingWebhookConfigurations()
	cfg, _ := api.Get(context.Background(), cfgName, metav1.GetOptions{})
	other, _ := Generate(names, t0, nil)
	cfg.Webhooks[0].ClientConfig.CABundle = other.CAPEM
	if _, err := api.Update(context.Background(), cfg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	served := renewing.Certificate()
	_ = cs.CoreV1().Secrets(ns).Delete(context.Background(), secretName, metav1.DeleteOptions{})
	_, _ = cs.CoreV1().Secrets(ns).Create(context.Background(), chartSecret(), metav1.CreateOptions{})
	if err := renewing.Sync(context.Background()); err == nil {
		t.Fatal("no error for a certificate that no caBundle trusts")
	}
	if renewing.Certificate() != served {
		t.Error("the served certificate changed to an untrusted one")
	}
}

func caBundleOf(t *testing.T, cs *fake.Clientset, i int) []byte {
	t.Helper()
	cfg, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), cfgName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Webhooks[i].ClientConfig.CABundle
}

func TestPatchCABundleAllWebhooks(t *testing.T) {
	b, _ := Generate(names, t0, nil)
	cs := newClient(webhookConfig("", "garbage"))
	if _, err := newManager(cs, t0).patchCABundle(context.Background(), cfgName, b.CAPEM, nil); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if got := caBundleOf(t, cs, i); string(got) != string(b.CAPEM) {
			t.Errorf("webhook %d: %q", i, got)
		}
	}
}

// The patch addresses webhooks by index, so it fails instead of writing into another
// webhook when the list changed since the read.
func TestPatchCABundleFailsOnChangedList(t *testing.T) {
	b, _ := Generate(names, t0, nil)
	cs := newClient(webhookConfig(""))
	cs.PrependReactor("patch", "mutatingwebhookconfigurations", func(k8stesting.Action) (bool, runtime.Object, error) {
		cfg := webhookConfig("")
		cfg.Webhooks[0].Name = "renamed"
		_ = cs.Tracker().Update(admissionv1.SchemeGroupVersion.WithResource("mutatingwebhookconfigurations"), cfg, "")
		return false, nil, nil
	})
	if _, err := newManager(cs, t0).patchCABundle(context.Background(), cfgName, b.CAPEM, nil); err == nil {
		t.Fatal("the patch hit a changed list")
	}
	if len(caBundleOf(t, cs, 0)) != 0 {
		t.Error("the caBundle was written")
	}
}

// The patch adds the CAs of the Secret in front and keeps the valid ones that are in
// the caBundle, so a replica with an old view of the Secret never shrinks it. It
// drops the expired ones.
func TestPatchCABundleKeepsValidCAs(t *testing.T) {
	cur, _ := Generate(names, t0, nil)
	other, _ := Generate(names, t0, nil)
	expired, _ := Generate(names, t0.Add(-CAValidity-2*time.Hour), nil)
	live := string(other.CAPEM) + string(expired.CAPEM)
	cs := newClient(webhookConfig(live))
	m := newManager(cs, t0)
	if _, err := m.patchCABundle(context.Background(), cfgName, cur.CAPEM, nil); err != nil {
		t.Fatal(err)
	}
	got := certsOf(t, caBundleOf(t, cs, 0))
	if len(got) != 2 || !got[0].Equal(certsOf(t, cur.CAPEM)[0]) || !got[1].Equal(certsOf(t, other.CAPEM)[0]) {
		t.Fatalf("caBundle holds %d CAs, want the current first and the other valid one", len(got))
	}
	// A bundle that holds the CAs already is left alone, whatever its order.
	n := actions(cs, "patch", "mutatingwebhookconfigurations")
	for _, ca := range [][]byte{cur.CAPEM, other.CAPEM} {
		if _, err := m.patchCABundle(context.Background(), cfgName, ca, nil); err != nil {
			t.Fatal(err)
		}
	}
	if actions(cs, "patch", "mutatingwebhookconfigurations") != n {
		t.Error("patched a caBundle that holds the CAs")
	}
}

func TestPatchCABundleReportsTrust(t *testing.T) {
	b, _ := Generate(names, t0, nil)
	other, _ := Generate(names, t0, nil)
	leaf := certsOf(t, b.CertPEM)[0]
	for name, tc := range map[string]struct {
		live string
		fail bool
		want bool
	}{
		"patched":                   {"", false, true},
		"issuer held, patch failed": {string(b.CAPEM), true, true},
		"patch failed":              {string(other.CAPEM), true, false},
	} {
		t.Run(name, func(t *testing.T) {
			cs := newClient(webhookConfig(tc.live))
			ca := b.CAPEM
			if tc.fail {
				// A CA of the Secret that the caBundle lacks makes a patch needed.
				ca = append(slices.Clone(b.CAPEM), other.CAPEM...)
				cs.PrependReactor("patch", "mutatingwebhookconfigurations", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("forbidden")
				})
			}
			got, err := newManager(cs, t0).patchCABundle(context.Background(), cfgName, ca, leaf)
			if (err != nil) != tc.fail || got != tc.want {
				t.Errorf("trusted %v, err %v; want %v, failure %v", got, err, tc.want, tc.fail)
			}
		})
	}
	// A configuration that does not exist is trusted: no webhook call goes through it.
	if ok, err := newManager(newClient(), t0).patchCABundle(context.Background(), cfgName, b.CAPEM, leaf); !ok || err != nil {
		t.Errorf("trusted %v, err %v for a missing configuration", ok, err)
	}
	// One that cannot be read trusts nothing.
	cs := newClient(webhookConfig(""))
	cs.PrependReactor("get", "mutatingwebhookconfigurations", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("unavailable")
	})
	if ok, err := newManager(cs, t0).patchCABundle(context.Background(), cfgName, b.CAPEM, leaf); ok || err == nil {
		t.Errorf("trusted %v, err %v for an unreadable configuration", ok, err)
	}
}

func TestRunRetriesUntilTheFirstCertificate(t *testing.T) {
	cs := newClient(webhookConfig(""))
	var mu sync.Mutex
	fail := true
	cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			fail = false
			return true, nil, errors.New("forbidden")
		}
		return false, nil, nil
	})
	m := newManager(cs, t0)
	m.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	deadline := time.Now().Add(retryInterval + 5*time.Second)
	for m.Certificate() == nil && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	if m.Certificate() == nil {
		t.Fatal("no certificate after the retry")
	}
}

func trusted(t *testing.T, cs *fake.Clientset, m *Manager, at time.Time) error {
	t.Helper()
	return trustedBy(caBundleOf(t, cs, 0), m, at)
}

func trustedBy(bundle []byte, m *Manager, at time.Time) error {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(bundle)
	leaf, _ := x509.ParseCertificate(m.Certificate().Certificate[0])
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: names[0], Roots: pool, CurrentTime: at})
	return err
}

// Replica A fills a Secret that was deleted and created empty again, while replica B
// still serves the old leaf.
func TestSyncDeletedSecretKeepsTrustOfOtherReplicas(t *testing.T) {
	cs := newClient(webhookConfig(""))
	a, b := newManager(cs, t0), newManager(cs, t0)
	for _, m := range []*Manager{a, b} {
		if err := m.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// Someone deletes the Secret and the chart or the GitOps tool creates it again, empty.
	_ = cs.CoreV1().Secrets(ns).Delete(context.Background(), secretName, metav1.DeleteOptions{})
	_, _ = cs.CoreV1().Secrets(ns).Create(context.Background(), chartSecret(), metav1.CreateOptions{})
	if err := a.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := trusted(t, cs, b, t0); err != nil {
		t.Errorf("replica B is untrusted after A recreated the Secret: %v", err)
	}
	if err := trusted(t, cs, a, t0); err != nil {
		t.Errorf("replica A serves an untrusted certificate: %v", err)
	}
}

// A webhook configuration that holds the CA of another origin, such as cert-manager,
// keeps it when this controller creates its Secret, so pods that serve its
// certificate stay trusted.
func TestSyncKeepsCAsOfOtherOrigins(t *testing.T) {
	foreign, _ := Generate(names, t0, nil)
	cs := newClient(webhookConfig(string(foreign.CAPEM)))
	m := newManager(cs, t0)
	if err := m.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caBundleOf(t, cs, 0))
	if _, err := certsOf(t, foreign.CertPEM)[0].Verify(x509.VerifyOptions{DNSName: names[0], Roots: pool, CurrentTime: t0}); err != nil {
		t.Errorf("the certificate of the other origin is untrusted: %v", err)
	}
	if err := trusted(t, cs, m, t0); err != nil {
		t.Errorf("own certificate untrusted: %v", err)
	}
}

// A Secret that this controller did not create is neither read nor overwritten.
func TestSyncRefusesForeignSecret(t *testing.T) {
	foreign := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: ns},
		Data:       map[string][]byte{"tls.crt": []byte("a"), "tls.key": []byte("b")},
	}
	cs := fake.NewSimpleClientset(webhookConfig(""), foreign)
	m := newManager(cs, t0)
	if err := m.Sync(context.Background()); err == nil {
		t.Fatal("no error for a Secret without the managed-by label")
	}
	if n := actions(cs, "update", "secrets") + actions(cs, "create", "secrets") + actions(cs, "delete", "secrets"); n != 0 {
		t.Errorf("%d writes to the foreign Secret", n)
	}
	if m.Certificate() != nil || string(getSecret(t, cs).Data["tls.crt"]) != "a" {
		t.Error("the foreign Secret was used or replaced")
	}
}

// The chart creates the Secret. A controller without it fails and retries, and has
// no right to create one.
func TestSyncMissingSecretIsNotCreated(t *testing.T) {
	cs := fake.NewSimpleClientset(webhookConfig(""))
	m := newManager(cs, t0)
	if err := m.Sync(context.Background()); err == nil {
		t.Fatal("no error for the missing Secret")
	}
	if n := actions(cs, "create", "secrets"); n != 0 || m.Certificate() != nil {
		t.Errorf("%d creates, certificate %v", n, m.Certificate() != nil)
	}
	// Once the chart creates it, the next sync fills it.
	if _, err := cs.CoreV1().Secrets(ns).Create(context.Background(), chartSecret(), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Sync(context.Background()); err != nil || m.Certificate() == nil {
		t.Fatalf("%v, certificate %v", err, m.Certificate() != nil)
	}
}

// When the CA is due, the replica that renews does not serve a certificate of the new
// CA before the webhooks trust it, and every certificate stays trusted at every
// step.
func TestSyncCARotationIsTrustedAtEveryStep(t *testing.T) {
	cs := newClient(webhookConfig(""))
	due := t0.Add(CAValidity*2/3 + time.Hour)
	// Leaf renewals up to the day the CA is due.
	m := newManager(cs, t0)
	for at := t0; at.Before(due.Add(-time.Hour)); at = at.Add(30 * 24 * time.Hour) {
		m.Now = func() time.Time { return at }
		if err := m.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// A replica that serves the certificate of the first CA and does not sync again.
	old := newManager(cs, due.Add(-2*time.Hour))
	if err := old.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	var untrusted []error
	cs.PrependReactor("patch", "mutatingwebhookconfigurations", func(k8stesting.Action) (bool, runtime.Object, error) {
		obj, _ := cs.Tracker().Get(admissionv1.SchemeGroupVersion.WithResource("mutatingwebhookconfigurations"), "", cfgName)
		if err := trustedBy(obj.(*admissionv1.MutatingWebhookConfiguration).Webhooks[0].ClientConfig.CABundle, m, m.now()); err != nil {
			untrusted = append(untrusted, err)
		}
		return false, nil, nil
	})
	step := func(at time.Time) {
		t.Helper()
		m.Now = func() time.Time { return at }
		if err := m.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := trusted(t, cs, m, at); err != nil {
			t.Fatalf("at %s: served certificate untrusted: %v", at, err)
		}
		if err := trustedBy(caBundleOf(t, cs, 0), old, at); err != nil {
			t.Fatalf("at %s: the old replica is untrusted: %v", at, err)
		}
	}
	step(due)
	if got := len(certsOf(t, getSecret(t, cs).Data["ca.crt"])); got != 2 {
		t.Fatalf("%d CAs after the first step, want 2", got)
	}
	step(due.Add(30 * time.Second))
	before := getSecret(t, cs)
	if string(before.Data["ca.key"]) != string(getSecret(t, cs).Data["ca.key"]) {
		t.Fatal("the signing CA changed before the delay")
	}
	step(due.Add(2 * time.Minute))
	after := getSecret(t, cs)
	if string(after.Data["ca.key"]) == string(before.Data["ca.key"]) || string(after.Data["tls.crt"]) == string(before.Data["tls.crt"]) {
		t.Error("the new CA did not sign after the delay")
	}
	if len(after.Data["ca-next.crt"]) != 0 {
		t.Error("the next CA is still pending")
	}
	if len(untrusted) > 0 {
		t.Errorf("the served certificate was untrusted during a patch: %v", untrusted[0])
	}
}

// A replica with an old view of the Secret does not shrink the caBundle that another
// replica extended.
func TestSyncStalePatchKeepsNewerCAs(t *testing.T) {
	cs := newClient(webhookConfig(""))
	if err := newManager(cs, t0).Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(CAValidity*2/3 + time.Hour)
	a, b := newManager(cs, at.Add(-2*time.Hour)), newManager(cs, at)
	stale, err := a.ensureSecret(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		b.Now = func() time.Time { return at }
		if err := b.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		at = at.Add(2 * time.Minute)
	}
	if _, err := a.patchCABundle(context.Background(), cfgName, stale.CAPEM, nil); err != nil {
		t.Fatal(err)
	}
	if err := trusted(t, cs, b, at); err != nil {
		t.Errorf("B serves an untrusted certificate after the stale patch of A: %v", err)
	}
}

func TestBackoff(t *testing.T) {
	var got []time.Duration
	for i := 1; i <= 8; i++ {
		got = append(got, backoff(i, time.Minute))
	}
	want := []time.Duration{3, 6, 12, 24, 48, 60, 60, 60}
	for i := range want {
		if got[i] != want[i]*time.Second {
			t.Fatalf("backoff %v, want %v seconds", got, want)
		}
	}
	if backoff(1, time.Second) != time.Second {
		t.Error("the backoff exceeds the interval")
	}
}

// A sync that fails after the certificate loaded is retried after the backoff
// delay, well before the regular interval.
func TestRunRetriesAfterALaterFailure(t *testing.T) {
	old := retryInterval
	retryInterval = 40 * time.Millisecond
	t.Cleanup(func() { retryInterval = old })

	cs := newClient(webhookConfig(""))
	var mu sync.Mutex
	gets := 0
	var failedAt, retriedAt time.Time
	cs.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		defer mu.Unlock()
		gets++
		switch gets {
		case 2:
			failedAt = time.Now()
			return true, nil, errors.New("unavailable")
		case 3:
			retriedAt = time.Now()
		}
		return false, nil, nil
	})
	m := newManager(cs, t0)
	m.Interval = 600 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	// Syncs: 1 at 0, 2 at the interval (fails), 3 one backoff later. Without the
	// backoff sync 3 would come one interval after sync 2.
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := gets
		mu.Unlock()
		if n >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if gets < 3 {
		t.Fatalf("%d syncs", gets)
	}
	gap := retriedAt.Sub(failedAt)
	if gap < retryInterval {
		t.Errorf("retried after %v, before the backoff delay %v", gap, retryInterval)
	}
	if gap > m.Interval/2 {
		t.Errorf("retried after %v, not well before the interval %v", gap, m.Interval)
	}
}
