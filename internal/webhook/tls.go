// SPDX-License-Identifier: GPL-3.0-only

package webhook

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"k8s.io/klog/v2"
)

// tlsConfig serves the current certificate of s.certs. TLS 1.3 is the minimum, the
// only client is the API server and the gateway, which both speak it.
func (s *server) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: s.certs.getCertificate,
	}
}

// certReloader serves the certificate of source if it is set. Otherwise it serves
// the certificate of two files and picks up a change by polling their metadata. The kubelet replaces a mounted Secret by swapping a
// symlink, so a stat that follows links sees a new file. A pair that does not
// load, as when only one of the two files is replaced yet, leaves the previous
// certificate in place and is retried at the next tick.
type certReloader struct {
	certFile, keyFile string
	interval          time.Duration
	// source, if set, owns the certificate and the files are not read.
	source func() *tls.Certificate

	cert atomic.Pointer[tls.Certificate]

	// The fields below belong to poll, which runs on one goroutine at a time.
	seen    [2]os.FileInfo
	lastErr string
}

func (r *certReloader) current() *tls.Certificate {
	if r.source != nil {
		return r.source()
	}
	return r.cert.Load()
}

func (r *certReloader) loaded() bool { return r.current() != nil }

func (r *certReloader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := r.current()
	if c == nil {
		return nil, errors.New("no certificate loaded")
	}
	return c, nil
}

// watch polls until ctx ends.
func (r *certReloader) watch(ctx context.Context) {
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.poll()
		}
	}
}

// poll loads the pair if a file changed since the last successful load.
func (r *certReloader) poll() {
	infos, changed, err := r.stat()
	if err == nil && !changed {
		return
	}
	if err == nil {
		err = r.load()
	}
	if err != nil {
		if msg := err.Error(); msg != r.lastErr {
			klog.ErrorS(err, "certificate not loaded", "keeping", r.loaded())
			r.lastErr = msg
		}
		return
	}
	r.seen = infos
	r.lastErr = ""
	klog.InfoS("certificate loaded", "cert", r.certFile)
}

func (r *certReloader) stat() (infos [2]os.FileInfo, changed bool, err error) {
	for i, f := range []string{r.certFile, r.keyFile} {
		fi, err := os.Stat(f)
		if err != nil {
			return infos, false, err
		}
		infos[i] = fi
		old := r.seen[i]
		if old == nil || !os.SameFile(old, fi) || !old.ModTime().Equal(fi.ModTime()) || old.Size() != fi.Size() {
			changed = true
		}
	}
	return infos, changed, nil
}

func (r *certReloader) load() error {
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	r.cert.Store(&c)
	return nil
}
