// SPDX-License-Identifier: GPL-3.0-only

// Package webhook is the admission webhook that injects the client sidecar. It
// needs no Kubernetes API access: everything it decides comes from the
// AdmissionRequest and the flags.
package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/inject"
)

const (
	// MutatePath is the admission endpoint the MutatingWebhookConfiguration calls.
	MutatePath = "/mutate"
	// DigestPath serves the digest of the render, for the gateway.
	DigestPath = "/v1/digest"

	certFile = "tls.crt"
	keyFile  = "tls.key"

	// certPollInterval is how often the certificate files are checked for a change.
	// The kubelet refreshes mounted Secrets about once a minute.
	certPollInterval = 10 * time.Second

	shutdownTimeout = 10 * time.Second
)

// DigestResponse is the body of GET DigestPath.
type DigestResponse struct {
	Digest string `json:"digest"`
	// Since is the time this webhook process started serving Digest, at second
	// resolution. A pod created after it that still carries another digest did not
	// pass through the webhook. It is zero on a response that lacks it.
	Since time.Time `json:"since"`
}

type server struct {
	inject         inject.Config
	namespaces     map[string]bool
	certs          *certReloader
	denyPrivileged bool
	// since is taken once at start, so it moves with every restart of the webhook.
	since time.Time
}

func newServer(cfg *config.ResolvedController) (*server, error) {
	ic := inject.Config{
		Image:   cfg.Flags.Image,
		Version: cfg.Version,
		Client:  cfg.Flags.ClientArgs,
		Addr:    cfg.Addr,
	}
	if err := ic.Validate(); err != nil {
		return nil, fmt.Errorf("webhook: %w", err)
	}
	if ic.Image == "" {
		return nil, errors.New("webhook: image is empty")
	}
	s := &server{
		since:          time.Now().UTC().Truncate(time.Second),
		denyPrivileged: cfg.Flags.DenyPrivileged,
		inject:         ic,
		namespaces:     map[string]bool{},
		certs: &certReloader{
			certFile: filepath.Join(cfg.Flags.TLSDir, certFile),
			keyFile:  filepath.Join(cfg.Flags.TLSDir, keyFile),
			interval: certPollInterval,
		},
	}
	for _, ns := range cfg.Namespaces {
		s.namespaces[ns] = true
	}
	return s, nil
}

// Run serves the admission webhook until ctx ends.
func Run(ctx context.Context, cfg *config.ResolvedController) error {
	s, err := newServer(cfg)
	if err != nil {
		return err
	}
	var lc net.ListenConfig
	httpsLn, err := lc.Listen(ctx, "tcp", cfg.Flags.Listen)
	if err != nil {
		return fmt.Errorf("webhook: %w", err)
	}
	healthLn, err := lc.Listen(ctx, "tcp", cfg.Flags.HealthListen)
	if err != nil {
		_ = httpsLn.Close()
		return fmt.Errorf("webhook: %w", err)
	}
	return s.serve(ctx, httpsLn, healthLn)
}

// serve runs the HTTPS and the probe server on the given listeners until ctx ends
// or one of them fails.
func (s *server) serve(ctx context.Context, httpsLn, healthLn net.Listener) error {
	s.certs.poll()

	https := newHTTPServer(s.handler())
	https.TLSConfig = s.tlsConfig()
	health := newHTTPServer(s.healthHandler())

	watchCtx, stopWatch := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		s.certs.watch(watchCtx)
	}()

	errc := make(chan error, 2)
	go func() { errc <- https.ServeTLS(httpsLn, "", "") }()
	go func() { errc <- health.Serve(healthLn) }()
	klog.InfoS("webhook serving", "https", httpsLn.Addr().String(), "health", healthLn.Addr().String())

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}

	stopWatch()
	<-watched
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	for _, srv := range []*http.Server{https, health} {
		if serr := srv.Shutdown(shutdownCtx); serr != nil {
			klog.ErrorS(serr, "webhook shutdown")
		}
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("webhook: %w", err)
	}
	return nil
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+MutatePath, s.mutate)
	mux.HandleFunc("GET "+DigestPath, s.digest)
	return mux
}

func (s *server) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.certs.loaded() {
			http.Error(w, "no certificate loaded", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

func (s *server) digest(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(DigestResponse{Digest: inject.Digest(s.inject), Since: s.since}); err != nil {
		klog.ErrorS(err, "write digest")
	}
}
