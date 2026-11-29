// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"flag"
	"net"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	// DefaultControllerListen is the address the controller serves HTTPS on. Ports above
	// 1024 keep the controller free of capabilities.
	DefaultControllerListen = ":8443"
	// DefaultHealthListen is the address of the plain HTTP probe port.
	DefaultHealthListen = ":8081"
	// DefaultTLSDir holds tls.crt and tls.key of the cert-manager Certificate.
	DefaultTLSDir = "/etc/podexit/tls"
)

// Controller is the flag set of `podexit controller`.
type Controller struct {
	Shared

	RoutedNamespaces List
	TLSDir           string
	Listen           string
	// HealthListen serves /healthz and /readyz over plain HTTP for the kubelet.
	HealthListen string
	// DenyPrivileged rejects pods of routed namespaces that hold a container able to
	// lift the leak lock. It is no part of the digest.
	DenyPrivileged bool

	// EvictStale evicts the pods whose sidecar does not match the current
	// configuration, one per EvictInterval.
	EvictStale    bool
	EvictInterval time.Duration
	// LeaseName and LeaseNamespace name the Lease that elects the replica that
	// evicts. The namespace is the one of the service account if empty.
	LeaseName      string
	LeaseNamespace string
	// Kubeconfig is the client configuration of the API server, the in-cluster one if empty.
	Kubeconfig string
}

// Register adds the flags to fs, with the defaults as values.
func (w *Controller) Register(fs *flag.FlagSet) {
	w.Shared.Register(fs)
	fs.Var(&w.RoutedNamespaces, "routed-namespaces", "comma separated namespaces whose pods are routed, the same list as the gateway, required")
	fs.StringVar(&w.TLSDir, "tls-dir", DefaultTLSDir, "directory with tls.crt and tls.key, reloaded on change")
	fs.StringVar(&w.Listen, "listen", DefaultControllerListen, "address to serve HTTPS on")
	fs.BoolVar(&w.DenyPrivileged, "deny-privileged", true, "reject pods of routed namespaces with a privileged container or one that adds NET_ADMIN, SYS_ADMIN, ALL or (with a shared process namespace) SYS_PTRACE, which can lift the leak lock. Off leaves the NetworkPolicy as the only guard")
	fs.BoolVar(&w.EvictStale, "evict-stale", true, "evict pods with a stale sidecar, one at a time")
	fs.DurationVar(&w.EvictInterval, "evict-interval", 30*time.Second, "minimum time between two evictions")
	fs.StringVar(&w.LeaseName, "lease-name", "podexit-controller", "name of the Lease that elects the replica that evicts")
	fs.StringVar(&w.LeaseNamespace, "lease-namespace", "", "namespace of the Lease, the namespace of the service account if empty")
	fs.StringVar(&w.Kubeconfig, "kubeconfig", "", "kubeconfig file for the API server, the in-cluster configuration if empty")
	fs.StringVar(&w.HealthListen, "health-listen", DefaultHealthListen, "address to serve the plain HTTP /healthz and /readyz probes on")
}

// ResolvedController holds the checked values of Controller.
type ResolvedController struct {
	// Flags is the raw flag struct.
	Flags Controller
	// Version is the version of the running binary, set by main. The configDigest
	// covers it.
	Version string
	ResolvedClientArgs
	Namespaces []string
}

// Validate checks the flags without touching the kernel.
func (w Controller) Validate() error {
	_, err := w.Resolve()
	return err
}

// Resolve checks the flags and returns the typed values.
func (w Controller) Resolve() (*ResolvedController, error) {
	var errs errList
	r := &ResolvedController{Flags: w}
	r.ResolvedClientArgs = w.resolve(&errs)

	if len(w.RoutedNamespaces) == 0 {
		errs.addf("-routed-namespaces is required")
	}
	seen := map[string]bool{}
	for _, ns := range w.RoutedNamespaces {
		if msgs := validation.IsDNS1123Label(ns); len(msgs) > 0 {
			errs.addf("-routed-namespaces entry %q is not a namespace name: %s", ns, strings.Join(msgs, ", "))
		}
		if seen[ns] {
			errs.addf("-routed-namespaces lists %q twice", ns)
		}
		seen[ns] = true
	}
	r.Namespaces = append([]string(nil), w.RoutedNamespaces...)

	if w.EvictStale && w.EvictInterval <= 0 {
		errs.addf("-evict-interval %s: must be positive while -evict-stale is on", w.EvictInterval)
	}
	if msgs := validation.IsDNS1123Subdomain(w.LeaseName); w.EvictStale && len(msgs) > 0 {
		errs.addf("-lease-name %q is not a name: %s", w.LeaseName, strings.Join(msgs, ", "))
	}
	if w.LeaseNamespace != "" {
		if msgs := validation.IsDNS1123Label(w.LeaseNamespace); len(msgs) > 0 {
			errs.addf("-lease-namespace %q is not a namespace name: %s", w.LeaseNamespace, strings.Join(msgs, ", "))
		}
	}
	if w.TLSDir == "" {
		errs.addf("-tls-dir must not be empty")
	}
	checkListen := func(flag, v string) {
		if _, port, err := net.SplitHostPort(v); err != nil {
			errs.addf("-%s %q: want [host]:port", flag, v)
		} else if _, err := parsePort(port); err != nil {
			errs.addf("-%s %q: %w", flag, v, err)
		}
	}
	checkListen("listen", w.Listen)
	checkListen("health-listen", w.HealthListen)
	if w.Listen == w.HealthListen {
		errs.addf("-listen and -health-listen must differ")
	}
	if err := errs.err(); err != nil {
		return nil, err
	}
	return r, nil
}
