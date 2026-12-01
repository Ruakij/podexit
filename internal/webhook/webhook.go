// SPDX-License-Identifier: GPL-3.0-only

// Package webhook is the admission webhook that injects the client sidecar. It
// needs no Kubernetes API access: everything it decides comes from the
// AdmissionRequest, the flags and the cluster IPs of the gateway Service that its
// Hooks resolve.
package webhook

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"time"

	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/inject"
)

const (
	// MutatePath is the admission endpoint the MutatingWebhookConfiguration calls.
	MutatePath = "/mutate"

	certFile = "tls.crt"
	keyFile  = "tls.key"

	// certPollInterval is how often the certificate files are checked for a change.
	// The kubelet refreshes mounted Secrets about once a minute.
	certPollInterval = 10 * time.Second

	shutdownTimeout = 10 * time.Second

	// readyTimeout bounds the gateway check of one readiness probe.
	readyTimeout = 4 * time.Second
)

// Hooks are the parts of the webhook that reach the cluster.
type Hooks struct {
	// Resolve returns the cluster IPs of the gateway Service, looked up afresh. An
	// error denies the admission.
	Resolve func(ctx context.Context) ([]netip.Addr, error)
	// Ready returns nil while the gateway answers with the configDigest of this
	// controller. It runs on every readiness probe.
	Ready func(ctx context.Context) error
	// Gate, if set, returns nil once the startup checks of the controller have
	// passed. Until then /readyz fails, so the webhook has no Service endpoint, while
	// /healthz answers.
	Gate func() error
	// Observe, if set, gets the pod digest of every admission that renders a
	// sidecar.
	Observe func(podDigest string)
	// Certificate, if set, returns the serving certificate, nil while there is none.
	// Unset, the server serves the pair in -tls-dir and reloads it on change.
	Certificate func() *tls.Certificate
}

type server struct {
	inject         inject.Config
	hooks          Hooks
	namespaces     map[string]bool
	certs          *certReloader
	denyPrivileged bool
}

func newServer(cfg *config.ResolvedController, hooks Hooks) (*server, error) {
	ic := inject.Config{
		Shared:  cfg.Flags.Shared,
		Version: cfg.Version,
		Addr:    cfg.Addr,
	}
	if err := ic.Validate(); err != nil {
		return nil, fmt.Errorf("webhook: %w", err)
	}
	if hooks.Resolve == nil || hooks.Ready == nil {
		return nil, errors.New("webhook: the hooks Resolve and Ready are required")
	}
	s := &server{
		denyPrivileged: cfg.Flags.DenyPrivileged,
		inject:         ic,
		hooks:          hooks,
		namespaces:     map[string]bool{},
		certs: &certReloader{
			certFile: filepath.Join(cfg.Flags.TLSDir, certFile),
			keyFile:  filepath.Join(cfg.Flags.TLSDir, keyFile),
			interval: certPollInterval,
			source:   hooks.Certificate,
		},
	}
	for _, ns := range cfg.Namespaces {
		s.namespaces[ns] = true
	}
	return s, nil
}

// Run serves the admission webhook until ctx ends.
func Run(ctx context.Context, cfg *config.ResolvedController, hooks Hooks) error {
	s, err := newServer(cfg, hooks)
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
	if s.certs.source == nil {
		s.certs.poll()
	}

	https := newHTTPServer(s.handler())
	https.TLSConfig = s.tlsConfig()
	health := newHTTPServer(s.healthHandler())

	watchCtx, stopWatch := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		if s.certs.source == nil {
			s.certs.watch(watchCtx)
		}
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
	return mux
}

func (s *server) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.hooks.Gate != nil {
			if err := s.hooks.Gate(); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		if !s.certs.loaded() {
			http.Error(w, "no certificate loaded", http.StatusServiceUnavailable)
			return
		}
		// A controller that is not ready has no Service endpoint, so the admission of
		// a routed pod fails (failurePolicy Fail) instead of rendering a sidecar
		// that does not fit the gateway.
		ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
		defer cancel()
		if err := s.hooks.Ready(ctx); err != nil {
			http.Error(w, "the gateway is not ready for this controller: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}
