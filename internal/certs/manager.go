// SPDX-License-Identifier: GPL-3.0-only

package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"
)

const (
	// DefaultInterval is the time between two syncs. A replica that did not renew
	// picks up the certificate of another one within it, and a caBundle that someone
	// overwrote is written back within it.
	DefaultInterval = time.Minute

	// maxAttempts bounds the update loop of one sync. Every retry follows a lost race
	// with another replica.
	maxAttempts = 5
)

const (
	managedByKey = "podexit.ruakij.github.io/managed-by"
	managedBy    = "podexit-controller"

	// The keys of the CA that replaces the signing one, see Bundle.
	keyNextCA        = "ca-next.crt"
	keyNextCAKey     = "ca-next.key"
	keyNextPublished = "ca-next.published"
)

// retryInterval is the time before the first retry of a failed sync. It doubles
// with every further failure up to the interval. It is a variable for tests.
var retryInterval = 3 * time.Second

// Manager keeps the Secret, the serving certificate and the caBundle of the webhook
// configurations in step. Every replica of the controller runs one: they need no
// leader, since the Secret is updated with optimistic concurrency, so the replicas
// that lose a race re-read the Secret of the winner.
type Manager struct {
	Client    kubernetes.Interface
	Namespace string
	// SecretName is the Secret that holds the bundle. The chart creates it.
	SecretName string
	// DNSNames are the names of the webhook Service the certificate covers.
	DNSNames []string
	// WebhookConfigs are the names of the MutatingWebhookConfigurations that get the
	// CA bundle.
	WebhookConfigs []string
	// Interval is DefaultInterval if zero.
	Interval time.Duration
	// Now is time.Now if nil.
	Now func() time.Time

	cert atomic.Pointer[tls.Certificate]
}

// Certificate returns the serving certificate, nil until the first sync succeeded.
func (m *Manager) Certificate() *tls.Certificate { return m.cert.Load() }

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) interval() time.Duration {
	if m.Interval > 0 {
		return m.Interval
	}
	return DefaultInterval
}

// backoff returns the wait after the given number of failed syncs in a row.
func backoff(fails int, interval time.Duration) time.Duration {
	d := retryInterval
	for i := 1; i < fails && d < interval; i++ {
		d *= 2
	}
	return min(d, interval)
}

// Run syncs until ctx ends. A failed sync is logged and retried with a growing
// wait, up to the interval, until one succeeds.
func (m *Manager) Run(ctx context.Context) {
	var lastErr string
	fails := 0
	for {
		wait := m.interval()
		if err := m.Sync(ctx); err != nil {
			fails++
			wait = backoff(fails, wait)
			if msg := err.Error(); msg != lastErr {
				klog.ErrorS(err, "webhook certificate sync failed", "secret", klog.KRef(m.Namespace, m.SecretName), "serving", m.Certificate() != nil)
				lastErr = msg
			}
		} else {
			fails, lastErr = 0, ""
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Sync reads the Secret, fills or renews what is due, writes the CAs into the
// webhook configurations and loads the certificate for serving. A certificate that
// differs from the served one is loaded only after the caBundle of every webhook
// holds its issuer, so the API server can verify what the replica serves and the
// readiness of the replica means that it can. The error of a webhook configuration
// that cannot be patched is returned, and the served certificate stays.
func (m *Manager) Sync(ctx context.Context) error {
	live, err := m.liveCAs(ctx)
	if err != nil {
		return err
	}
	b, err := m.ensureSecret(ctx, live)
	if err != nil {
		return err
	}
	cert, err := b.Certificate()
	if err != nil {
		return fmt.Errorf("serving certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("serving certificate: %w", err)
	}
	var errs []error
	trusted := true
	for _, name := range m.WebhookConfigs {
		ok, err := m.patchCABundle(ctx, name, b.CAPEM, leaf)
		if err != nil {
			errs = append(errs, fmt.Errorf("webhook configuration %s: %w", name, err))
		}
		trusted = trusted && ok
	}
	if old := m.cert.Load(); old == nil || !sameCert(old, cert) {
		if trusted {
			m.cert.Store(cert)
			klog.InfoS("webhook certificate loaded", "secret", klog.KRef(m.Namespace, m.SecretName))
		} else {
			errs = append(errs, errors.New("the issuer of the serving certificate is not in the caBundle of every webhook yet"))
		}
	}
	return errors.Join(errs...)
}

func sameCert(a, b *tls.Certificate) bool {
	return len(a.Certificate) > 0 && len(b.Certificate) > 0 && string(a.Certificate[0]) == string(b.Certificate[0])
}

// liveCAs returns the CAs that the webhooks of the configurations trust now. A new
// bundle keeps them, since replicas of this controller or of the other TLS mode may
// still serve certificates of them.
func (m *Manager) liveCAs(ctx context.Context) ([]byte, error) {
	var out []byte
	for _, name := range m.WebhookConfigs {
		cfg, err := m.Client.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("webhook configuration %s: %w", name, err)
		}
		for _, w := range cfg.Webhooks {
			out = append(out, w.ClientConfig.CABundle...)
		}
	}
	return joinCAs(m.now(), out), nil
}

// ensureSecret returns the bundle of the Secret after it is current. The chart
// creates the Secret without data, and the Manager only fills and renews it, so a
// missing Secret is an error that the next sync retries: the controller has no
// right to create one. A replica that updates first makes the update of another one
// fail with Conflict, and the loop reads the Secret again, which then needs no
// change. A Secret without the managed-by label of the chart is left alone. live is
// the CA bundle of the webhooks, see liveCAs.
func (m *Manager) ensureSecret(ctx context.Context, live []byte) (*Bundle, error) {
	secrets := m.Client.CoreV1().Secrets(m.Namespace)
	var lastErr error
	for range maxAttempts {
		s, err := secrets.Get(ctx, m.SecretName, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("secret %s does not exist: the chart creates it, this controller does not", m.SecretName)
		}
		if err != nil {
			return nil, fmt.Errorf("get secret: %w", err)
		}
		if s.Labels[managedByKey] != managedBy {
			return nil, fmt.Errorf("secret %s exists without the label %s=%s and is not overwritten", m.SecretName, managedByKey, managedBy)
		}
		old := bundleOf(s)
		next, err := Reconcile(old, m.DNSNames, live, m.now(), m.interval())
		if err != nil {
			return nil, err
		}
		if next == nil {
			return old, nil
		}
		s = s.DeepCopy()
		fill(s, next)
		_, err = secrets.Update(ctx, s, metav1.UpdateOptions{})
		if err == nil {
			klog.InfoS("webhook certificate written", "secret", klog.KRef(m.Namespace, m.SecretName))
			return next, nil
		}
		if apierrors.IsConflict(err) {
			lastErr = err
			continue
		}
		return nil, fmt.Errorf("update secret: %w", err)
	}
	return nil, fmt.Errorf("secret %s kept changing under this replica: %w", m.SecretName, lastErr)
}

func fill(s *corev1.Secret, b *Bundle) {
	s.Data = map[string][]byte{
		keyCert:  b.CertPEM,
		keyKey:   b.KeyPEM,
		keyCA:    b.CAPEM,
		keyCAKey: b.CAKeyPEM,
	}
	if len(b.NextCAPEM) > 0 {
		s.Data[keyNextCA] = b.NextCAPEM
		s.Data[keyNextCAKey] = b.NextCAKeyPEM
		s.Data[keyNextPublished] = []byte(b.NextPublished.UTC().Format(time.RFC3339))
	}
}

func bundleOf(s *corev1.Secret) *Bundle {
	b := &Bundle{
		CertPEM:      s.Data[keyCert],
		KeyPEM:       s.Data[keyKey],
		CAPEM:        s.Data[keyCA],
		CAKeyPEM:     s.Data[keyCAKey],
		NextCAPEM:    s.Data[keyNextCA],
		NextCAKeyPEM: s.Data[keyNextCAKey],
	}
	// A time that does not parse stays zero, which Reconcile restarts.
	b.NextPublished, _ = time.Parse(time.RFC3339, string(s.Data[keyNextPublished]))
	return b
}

// patchCABundle makes clientConfig.caBundle of every webhook of the configuration
// hold the CAs of ca. It adds the missing ones in front of the others and drops
// expired ones, but never removes a CA that is still valid: a replica that read the
// Secret before another one rotated the CA must not shrink what the other wrote. It
// patches nothing while all webhooks hold the CAs of ca already, so a replica that
// syncs after another one leaves the object alone. The test operations make the
// patch fail instead of hitting another webhook if the list changed since the read.
//
// trusted reports whether the caBundle of every webhook trusts leaf after the call,
// with the old caBundle if the patch failed. It is true for a nil leaf and for a
// configuration that does not exist, since the API server calls no webhook through it.
func (m *Manager) patchCABundle(ctx context.Context, name string, ca []byte, leaf *x509.Certificate) (bool, error) {
	api := m.Client.AdmissionregistrationV1().MutatingWebhookConfigurations()
	cfg, err := api.Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		klog.InfoS("webhook configuration does not exist, nothing to trust", "configuration", name)
		return true, nil
	}
	if err != nil {
		return false, err
	}
	now := m.now()
	type op struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value"`
	}
	var ops []op
	merged := make([][]byte, len(cfg.Webhooks))
	for i, w := range cfg.Webhooks {
		merged[i] = w.ClientConfig.CABundle
		if want, changed := mergeCAs(ca, w.ClientConfig.CABundle, now); changed {
			merged[i] = want
			p := fmt.Sprintf("/webhooks/%d", i)
			ops = append(ops,
				op{"test", p + "/name", w.Name},
				// add replaces an existing member and creates a missing one, and the
				// bytes are base64 in JSON.
				op{"add", p + "/clientConfig/caBundle", want},
			)
		}
	}
	if len(ops) > 0 {
		data, err := json.Marshal(ops)
		if err == nil {
			_, err = api.Patch(ctx, name, types.JSONPatchType, data, metav1.PatchOptions{})
		}
		if err != nil {
			for i, w := range cfg.Webhooks {
				merged[i] = w.ClientConfig.CABundle
			}
			return issuedByAny(leaf, merged, now), err
		}
		klog.InfoS("webhook caBundle written", "configuration", name)
	}
	return issuedByAny(leaf, merged, now), nil
}

// mergeCAs returns the CAs of want followed by the other CAs of live that have not
// expired. changed is false while live holds all certificates of want and none that
// expired, and then live is the right content whatever its order.
func mergeCAs(want, live []byte, now time.Time) (merged []byte, changed bool) {
	merged = joinCAs(now, want, live)
	return merged, !sameCerts(merged, live)
}

// sameCerts reports whether a and b hold the same certificates.
func sameCerts(a, b []byte) bool {
	set := func(p []byte) map[string]bool {
		out := map[string]bool{}
		for {
			var blk *pem.Block
			blk, p = pem.Decode(p)
			if blk == nil {
				return out
			}
			out[string(blk.Bytes)] = true
		}
	}
	sa, sb := set(a), set(b)
	if len(sa) != len(sb) {
		return false
	}
	for k := range sa {
		if !sb[k] {
			return false
		}
	}
	return true
}

// issuedByAny reports whether every bundle holds a valid CA that signed leaf.
func issuedByAny(leaf *x509.Certificate, bundles [][]byte, now time.Time) bool {
	if leaf == nil {
		return true
	}
	for _, b := range bundles {
		ok := false
		for rest := b; !ok; {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			c, err := x509.ParseCertificate(blk.Bytes)
			ok = err == nil && now.Before(c.NotAfter) && leaf.CheckSignatureFrom(c) == nil
		}
		if !ok {
			return false
		}
	}
	return true
}
