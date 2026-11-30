// SPDX-License-Identifier: GPL-3.0-only

package certs

import (
	"crypto/x509"
	"encoding/pem"
	"slices"
	"testing"
	"time"
)

var names = []string{"svc", "svc.ns", "svc.ns.svc", "svc.ns.svc.cluster.local"}

var t0 = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// delay is the time a next CA is published before it signs.
const delay = time.Minute

func reconcile(b *Bundle, dns []string, at time.Time) (*Bundle, error) {
	return Reconcile(b, dns, nil, at, delay)
}

func certsOf(t *testing.T, p []byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, p = pem.Decode(p)
		if blk == nil {
			return out
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
}

// verify checks the serving certificate of b against the CA bundle for every name, at at.
func verify(t *testing.T, b *Bundle, at time.Time, want ...string) {
	t.Helper()
	if want == nil {
		want = names
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b.CAPEM) {
		t.Fatal("no CA in the bundle")
	}
	leaf := certsOf(t, b.CertPEM)[0]
	for _, n := range want {
		_, err := leaf.Verify(x509.VerifyOptions{DNSName: n, Roots: pool, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if err != nil {
			t.Errorf("verify %s at %s: %v", n, at, err)
		}
	}
	if _, err := b.Certificate(); err != nil {
		t.Errorf("serving pair: %v", err)
	}
}

func TestGenerate(t *testing.T) {
	b, err := Generate(names, t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	verify(t, b, t0)
	ca := certsOf(t, b.CAPEM)
	if len(ca) != 1 || !ca[0].IsCA || ca[0].NotAfter.Sub(t0) != CAValidity {
		t.Fatalf("CA: %+v", ca)
	}
	leaf := certsOf(t, b.CertPEM)[0]
	if leaf.NotAfter.Sub(t0) != CertValidity || leaf.IsCA {
		t.Fatalf("leaf: notAfter %s isCA %v", leaf.NotAfter, leaf.IsCA)
	}
	if !slices.Equal(leaf.DNSNames, names) {
		t.Fatalf("SANs %v", leaf.DNSNames)
	}
	// Valid a little before now, for nodes with a slow clock.
	verify(t, b, t0.Add(-30*time.Minute))
	if _, err := Generate(nil, t0, nil); err == nil {
		t.Fatal("no names accepted")
	}
}

func TestReconcileDecision(t *testing.T) {
	old, err := Generate(names, t0, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldLeaf := certsOf(t, old.CertPEM)[0]
	oldCA := certsOf(t, old.CAPEM)[0]
	leafDue := t0.Add(CertValidity * 2 / 3)

	for _, tc := range []struct {
		name         string
		at           time.Time
		names        []string
		wantNew      bool
		wantNewCA    bool
		wantCARetain int
		keepsLeaf    bool
	}{
		{"fresh", t0.Add(time.Hour), names, false, false, 1, false},
		{"before two thirds", leafDue.Add(-24 * time.Hour), names, false, false, 1, false},
		{"leaf at two thirds", leafDue.Add(time.Hour), names, true, false, 1, false},
		{"names added", t0.Add(time.Hour), append(slices.Clone(names), "other"), true, false, 1, false},
		{"names reordered", t0.Add(time.Hour), []string{names[3], names[2], names[1], names[0]}, false, false, 1, false},
		{"names removed", t0.Add(time.Hour), names[:2], true, false, 1, false},
		// The next CA is published and does not sign yet. The old certificate expired.
		{"CA at two thirds", t0.Add(CAValidity*2/3 + time.Hour), names, true, false, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := reconcile(old, tc.names, tc.at)
			if err != nil {
				t.Fatal(err)
			}
			if (got != nil) != tc.wantNew {
				t.Fatalf("new bundle %v, want %v", got != nil, tc.wantNew)
			}
			if got == nil {
				return
			}
			verify(t, got, tc.at, tc.names...)
			if n := len(certsOf(t, got.CAPEM)); n != tc.wantCARetain {
				t.Errorf("%d CAs in the bundle, want %d", n, tc.wantCARetain)
			}
			newCA := certsOf(t, got.CAPEM)[0]
			if (!newCA.Equal(oldCA)) != tc.wantNewCA {
				t.Errorf("CA changed %v, want %v", !newCA.Equal(oldCA), tc.wantNewCA)
			}
			if certsOf(t, got.CertPEM)[0].Equal(oldLeaf) == !tc.keepsLeaf {
				t.Errorf("serving certificate kept %v, want %v", !tc.keepsLeaf, tc.keepsLeaf)
			}
			// The input is not modified.
			if string(old.CertPEM) != string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldLeaf.Raw})) {
				t.Error("old bundle was modified")
			}
		})
	}
}

// walk runs Reconcile from one time to another in steps, as the sync loop does over
// the years, and returns the latest bundle.
func walk(t *testing.T, b *Bundle, from, to time.Time) *Bundle {
	t.Helper()
	for at := from; !at.After(to); at = at.Add(30 * 24 * time.Hour) {
		n, err := reconcile(b, names, at)
		if err != nil {
			t.Fatal(err)
		}
		if n != nil {
			b = n
		}
	}
	return b
}

// A CA that is due is published first and signs after the delay. At no step a
// serving certificate lacks a CA in the bundle that signed it, and the earlier CA
// stays in the bundle until it expired.
func TestCARotationTwoPhase(t *testing.T) {
	first, _ := Generate(names, t0, nil)
	caDue := t0.Add(CAValidity * 2 / 3)
	before := walk(t, first, t0, caDue.Add(-time.Hour))
	if n := len(certsOf(t, before.CAPEM)); n != 1 || len(before.NextCAPEM) != 0 {
		t.Fatalf("%d CAs and a next CA %v before the CA is due", n, len(before.NextCAPEM) != 0)
	}

	at := caDue.Add(time.Hour)
	published, err := reconcile(before, names, at)
	if err != nil || published == nil {
		t.Fatalf("%v %v", published, err)
	}
	cas := certsOf(t, published.CAPEM)
	if len(cas) != 2 || !cas[0].Equal(certsOf(t, first.CAPEM)[0]) {
		t.Fatalf("published bundle: %d CAs, the signing CA first is %v", len(cas), len(cas) > 0 && cas[0].Equal(certsOf(t, first.CAPEM)[0]))
	}
	if !cas[1].Equal(certsOf(t, published.NextCAPEM)[0]) || published.NextPublished != at {
		t.Error("the next CA is not second in the bundle or has no publish time")
	}
	if string(published.CAKeyPEM) != string(before.CAKeyPEM) || string(published.CertPEM) != string(before.CertPEM) {
		t.Error("the signing CA or the certificate changed before the next CA was published for the delay")
	}
	verify(t, published, at)

	// Nothing changes while the delay runs, and the next CA signs after it.
	if n, _ := reconcile(published, names, at.Add(delay/2)); n != nil {
		t.Error("changed before the delay passed")
	}
	at2 := at.Add(delay)
	promoted, err := reconcile(published, names, at2)
	if err != nil || promoted == nil {
		t.Fatalf("%v %v", promoted, err)
	}
	cas = certsOf(t, promoted.CAPEM)
	if len(cas) != 2 || !cas[0].Equal(certsOf(t, published.NextCAPEM)[0]) || !cas[1].Equal(certsOf(t, first.CAPEM)[0]) {
		t.Fatal("the next CA is not first, followed by the earlier one")
	}
	if len(promoted.NextCAPEM) != 0 || len(promoted.NextCAKeyPEM) != 0 || !promoted.NextPublished.IsZero() {
		t.Error("the next CA is still pending")
	}
	verify(t, promoted, at2)
	// The certificate of the earlier CA stays trusted.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(promoted.CAPEM)
	if _, err := certsOf(t, before.CertPEM)[0].Verify(x509.VerifyOptions{Roots: pool, CurrentTime: at2}); err != nil {
		t.Errorf("the earlier serving certificate is not trusted: %v", err)
	}
	if n, _ := reconcile(promoted, names, at2.Add(time.Hour)); n != nil {
		t.Error("changed after the promotion")
	}

	// The earlier CA leaves the bundle with the next write after it expired.
	later := certsOf(t, first.CAPEM)[0].NotAfter.Add(CertValidity)
	next := walk(t, promoted, at2, later)
	if n := len(certsOf(t, next.CAPEM)); n != 1 {
		t.Errorf("%d CAs after the earlier one expired, want 1", n)
	}
	verify(t, next, later)
}

// A pending CA without publish time or with a broken key is repaired.
func TestReconcilePendingCAIsRepaired(t *testing.T) {
	first, _ := Generate(names, t0, nil)
	at := t0.Add(CAValidity*2/3 + time.Hour)
	published, _ := reconcile(first, names, at)

	noTime := *published
	noTime.NextPublished = time.Time{}
	got, err := reconcile(&noTime, names, at.Add(time.Hour))
	if err != nil || got == nil || got.NextPublished.IsZero() || len(got.NextCAPEM) == 0 {
		t.Fatalf("a pending CA without a publish time is not restarted: %+v %v", got, err)
	}
	if string(got.CAKeyPEM) != string(first.CAKeyPEM) {
		t.Error("the signing CA changed")
	}

	// A publish time in the future would delay the promotion beyond the delay.
	future := *published
	future.NextPublished = at.Add(delay + time.Hour)
	got, err = reconcile(&future, names, at)
	if err != nil || got == nil || !got.NextPublished.Equal(at) {
		t.Fatalf("a publish time in the future is not reset to now: %+v %v", got, err)
	}
	if got.NextPublished.After(at) {
		t.Error("publish time after now")
	}

	broken := *published
	broken.NextCAKeyPEM = []byte("x")
	got, err = reconcile(&broken, names, at)
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	// The broken pending CA is dropped and, as the CA is still due, published anew.
	if len(got.NextCAPEM) == 0 || string(got.NextCAPEM) == string(published.NextCAPEM) {
		t.Error("the broken pending CA stays")
	}
}

// A new bundle trusts the CAs that the webhooks trust now and the CAs of the bundle
// that it replaces, as long as they are valid.
func TestGenerateKeepsTrustedCAs(t *testing.T) {
	a, _ := Generate(names, t0, nil)
	b, _ := Generate(names, t0, nil)
	expired, _ := Generate(names, t0.Add(-CAValidity-2*time.Hour), nil)
	b2, err := Generate(names, t0, slices.Concat(a.CAPEM, b.CAPEM, expired.CAPEM, []byte("garbage")))
	if err != nil {
		t.Fatal(err)
	}
	cas := certsOf(t, b2.CAPEM)
	if len(cas) != 3 {
		t.Fatalf("%d CAs, want the new one and two kept", len(cas))
	}
	if !cas[1].Equal(certsOf(t, a.CAPEM)[0]) || !cas[2].Equal(certsOf(t, b.CAPEM)[0]) {
		t.Error("the kept CAs are not in the order given")
	}
	verify(t, b2, t0)

	// A bundle that does not parse is replaced and keeps its CA and the live ones.
	broken := &Bundle{CAPEM: a.CAPEM, CAKeyPEM: []byte("x")}
	got, err := Reconcile(broken, names, b.CAPEM, t0, delay)
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	if n := len(certsOf(t, got.CAPEM)); n != 3 {
		t.Errorf("%d CAs after replacing a broken bundle, want 3", n)
	}
}

// issue signs for less than a year when the CA ends earlier, never beyond it.
func TestIssueNeverOutlivesCA(t *testing.T) {
	caCert, caKey, _, _, err := newCA(t0)
	if err != nil {
		t.Fatal(err)
	}
	at := caCert.NotAfter.Add(-100 * 24 * time.Hour)
	certPEM, _, err := issue(caCert, caKey, names, at)
	if err != nil {
		t.Fatal(err)
	}
	leaf := certsOf(t, certPEM)[0]
	if !leaf.NotAfter.Equal(caCert.NotAfter) {
		t.Fatalf("leaf ends %s, want the end of the CA %s", leaf.NotAfter, caCert.NotAfter)
	}
	// With room left it is the usual lifetime.
	certPEM, _, _ = issue(caCert, caKey, names, t0)
	if got := certsOf(t, certPEM)[0].NotAfter.Sub(t0); got != CertValidity {
		t.Errorf("lifetime %s", got)
	}
}

func TestReconcileReplacesBrokenBundles(t *testing.T) {
	good, _ := Generate(names, t0, nil)
	other, _ := Generate(names, t0, nil)
	for name, b := range map[string]*Bundle{
		"nil":                  nil,
		"empty":                {},
		"garbage":              {CAPEM: []byte("x"), CAKeyPEM: []byte("y"), CertPEM: []byte("z"), KeyPEM: []byte("w")},
		"CA key of another CA": {CAPEM: good.CAPEM, CAKeyPEM: other.CAKeyPEM, CertPEM: good.CertPEM, KeyPEM: good.KeyPEM},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := reconcile(b, names, t0)
			if err != nil || got == nil {
				t.Fatalf("%v %v", got, err)
			}
			verify(t, got, t0)
		})
	}
	// A leaf of another CA or with another key is replaced, the CA stays.
	for name, b := range map[string]*Bundle{
		"leaf of another CA": {CAPEM: good.CAPEM, CAKeyPEM: good.CAKeyPEM, CertPEM: other.CertPEM, KeyPEM: other.KeyPEM},
		"key mismatch":       {CAPEM: good.CAPEM, CAKeyPEM: good.CAKeyPEM, CertPEM: good.CertPEM, KeyPEM: other.KeyPEM},
		"leaf missing":       {CAPEM: good.CAPEM, CAKeyPEM: good.CAKeyPEM},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := reconcile(b, names, t0)
			if err != nil || got == nil {
				t.Fatalf("%v %v", got, err)
			}
			verify(t, got, t0)
			if !certsOf(t, got.CAPEM)[0].Equal(certsOf(t, good.CAPEM)[0]) {
				t.Error("the CA changed")
			}
		})
	}
}
