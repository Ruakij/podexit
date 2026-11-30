// SPDX-License-Identifier: GPL-3.0-only

// Package certs keeps the serving certificate of the webhook. A Manager fills one
// Secret, which the chart creates, with a self-signed CA and a certificate signed by
// it, renews both before they expire, serves the certificate from memory and writes
// the CA into the webhook configurations.
package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
)

const (
	// CAValidity is the lifetime of the CA.
	CAValidity = 10 * 365 * 24 * time.Hour
	// CertValidity is the lifetime of the serving certificate.
	CertValidity = 365 * 24 * time.Hour

	// A certificate is due for renewal after renewNum/renewDen of its lifetime: two
	// thirds, so a serving certificate is renewed after eight months and a CA after
	// about six and a half years.
	renewNum, renewDen = 2, 3

	// backdate is subtracted from NotBefore so a node with a slow clock accepts a
	// fresh certificate.
	backdate = time.Hour

	// The keys of the Secret. They are the names kubernetes.io/tls uses, e.g. cert-manager writes them.
	keyCert   = "tls.crt"
	keyKey    = "tls.key"
	keyCA     = "ca.crt"
	keyCAKey  = "ca.key"
	caSubject = "podexit webhook CA"
)

// Bundle is the content of the Secret.
type Bundle struct {
	// CAPEM is the CA bundle for the webhook configurations: the CA that signs the
	// serving certificate first, then the pending CA, then earlier CAs that have not
	// expired, so a serving certificate of an earlier CA is trusted while the
	// replicas pick up the new one.
	CAPEM []byte
	// CAKeyPEM is the private key of the signing CA, PKCS#8.
	CAKeyPEM []byte
	// CertPEM and KeyPEM are the serving certificate and its PKCS#8 key.
	CertPEM, KeyPEM []byte

	// NextCAPEM and NextCAKeyPEM are the CA that replaces the signing one, empty
	// outside a CA rotation. It is part of CAPEM from NextPublished on and signs
	// serving certificates only once it has been published for a while, so every
	// webhook configuration trusts it before a certificate of it is served.
	NextCAPEM, NextCAKeyPEM []byte
	NextPublished           time.Time
}

// Generate returns a new CA and a serving certificate for dnsNames. The CAPEM
// keeps the certificates of trusted that have not expired behind the new CA, so
// replicas that serve a certificate of an earlier CA stay trusted.
func Generate(dnsNames []string, now time.Time, trusted []byte) (*Bundle, error) {
	caCert, caKey, caPEM, caKeyPEM, err := newCA(now)
	if err != nil {
		return nil, err
	}
	certPEM, keyPEM, err := issue(caCert, caKey, dnsNames, now)
	if err != nil {
		return nil, err
	}
	return &Bundle{CAPEM: joinCAs(now, caPEM, trusted), CAKeyPEM: caKeyPEM, CertPEM: certPEM, KeyPEM: keyPEM}, nil
}

// Reconcile returns the bundle that replaces old, or nil while old needs no change.
// A serving certificate is renewed when it is due, does not cover dnsNames or is
// not signed by the signing CA. A bundle that does not parse is replaced by a new
// one that keeps the CAs of old and of trusted.
//
// A CA that is due is renewed in two steps. The first publishes the next CA in
// CAPEM. The second, at least delay later, makes it the signing CA and issues a
// certificate with it. The webhook configurations trust the next CA from the first
// step on, so no replica serves a certificate that the API server cannot verify.
func Reconcile(old *Bundle, dnsNames []string, trusted []byte, now time.Time, delay time.Duration) (*Bundle, error) {
	if old == nil {
		return Generate(dnsNames, now, trusted)
	}
	ca, caKey, err := parseKeyPair(old.CAPEM, old.CAKeyPEM)
	if err != nil || !now.Before(ca.NotAfter) {
		return Generate(dnsNames, now, slices.Concat(old.CAPEM, trusted))
	}
	next := *old
	changed := false
	reissue := false

	nextCA, nextKey, nerr := parseKeyPair(old.NextCAPEM, old.NextCAKeyPEM)
	pending := nerr == nil && now.Before(nextCA.NotAfter)
	if !pending && (len(old.NextCAPEM) > 0 || len(old.NextCAKeyPEM) > 0) {
		next.NextCAPEM, next.NextCAKeyPEM, next.NextPublished = nil, nil, time.Time{}
		changed = true
	}
	switch {
	case pending && (old.NextPublished.IsZero() || old.NextPublished.After(now.Add(delay))):
		next.NextPublished = now
		changed = true
	case pending && !now.Before(old.NextPublished.Add(delay)):
		ca, caKey = nextCA, nextKey
		next.CAKeyPEM = old.NextCAKeyPEM
		next.NextCAPEM, next.NextCAKeyPEM, next.NextPublished = nil, nil, time.Time{}
		pending, changed, reissue = false, true, true
	case !pending && due(ca, now):
		var caPEM, keyPEM []byte
		_, _, caPEM, keyPEM, err = newCA(now)
		if err != nil {
			return nil, err
		}
		next.NextCAPEM, next.NextCAKeyPEM, next.NextPublished = caPEM, keyPEM, now
		pending, changed = true, true
	}

	var pendingPEM []byte
	if pending {
		pendingPEM = next.NextCAPEM
	}
	caPEM := joinCAs(now, certPEM(ca), pendingPEM, old.CAPEM)
	if !bytes.Equal(caPEM, old.CAPEM) {
		next.CAPEM = caPEM
		changed = true
	}
	if reissue || !leafOK(&next, ca, dnsNames, now) {
		next.CertPEM, next.KeyPEM, err = issue(ca, caKey, dnsNames, now)
		if err != nil {
			return nil, err
		}
		changed = true
	}
	if !changed {
		return nil, nil
	}
	return &next, nil
}

// Certificate returns the serving certificate of b.
func (b *Bundle) Certificate() (*tls.Certificate, error) {
	c, err := tls.X509KeyPair(b.CertPEM, b.KeyPEM)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// due reports whether c has used up its renewal share of the lifetime.
func due(c *x509.Certificate, now time.Time) bool {
	life := c.NotAfter.Sub(c.NotBefore)
	return !now.Before(c.NotBefore.Add(life * renewNum / renewDen))
}

// leafOK reports whether the serving certificate of b is signed by ca, covers
// exactly dnsNames, matches its key and is not due.
func leafOK(b *Bundle, ca *x509.Certificate, dnsNames []string, now time.Time) bool {
	pair, err := tls.X509KeyPair(b.CertPEM, b.KeyPEM)
	if err != nil {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.CheckSignatureFrom(ca) != nil {
		return false
	}
	want := slices.Clone(dnsNames)
	got := slices.Clone(leaf.DNSNames)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		return false
	}
	if leaf.NotAfter.After(ca.NotAfter) {
		return false
	}
	return !due(leaf, now)
}

// parseKeyPair returns the first CA certificate of certPEM and its key.
func parseKeyPair(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || !ca.IsCA {
		return nil, nil, errors.New("the CA is not an ECDSA CA certificate")
	}
	return ca, key, nil
}

// joinCAs returns the certificates of all pems that have not expired, without
// duplicates and in the order they appear.
func joinCAs(now time.Time, pems ...[]byte) []byte {
	var out []byte
	seen := map[string]bool{}
	for _, p := range pems {
		for {
			var blk *pem.Block
			blk, p = pem.Decode(p)
			if blk == nil {
				break
			}
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil || !now.Before(c.NotAfter) || seen[string(blk.Bytes)] {
				continue
			}
			seen[string(blk.Bytes)] = true
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})...)
		}
	}
	return out
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func serial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("serial number: %w", err)
	}
	return n, nil
}

func newCA(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("CA key: %w", err)
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: caSubject},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(CAValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, nil
}

// issue signs a serving certificate for dnsNames. It ends no later than the CA.
func issue(ca *x509.Certificate, caKey *ecdsa.PrivateKey, dnsNames []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	if len(dnsNames) == 0 {
		return nil, nil, errors.New("no DNS names for the serving certificate")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("serving key: %w", err)
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.Add(CertValidity)
	if notAfter.After(ca.NotAfter) {
		notAfter = ca.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		NotBefore:             now.Add(-backdate),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("serving certificate: %w", err)
	}
	keyPEM, err = encodeKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, nil
}

func encodeKey(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("encode key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
