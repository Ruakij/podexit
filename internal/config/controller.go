// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"flag"
	"net"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/Ruakij/podexit/internal/addr"
)

const (
	// DefaultWebhookListen is the address the webhook serves HTTPS on. Ports above
	// 1024 keep the webhook free of capabilities.
	DefaultWebhookListen = ":8443"
	// DefaultHealthListen is the address of the plain HTTP probe port.
	DefaultHealthListen = ":8081"
	// DefaultTLSDir holds tls.crt and tls.key of the cert-manager Certificate.
	DefaultTLSDir = "/etc/podexit/tls"
)

// Controller is the flag set of `podexit controller`.
type Controller struct {
	ClientArgs
	Addressing

	RoutedNamespaces List
	// Image is the image of the injected client container, the one the webhook runs.
	Image  string
	TLSDir string
	Listen string
	// HealthListen serves /healthz and /readyz over plain HTTP for the kubelet.
	HealthListen string
	// DenyPrivileged rejects pods of routed namespaces that hold a container able to
	// lift the leak lock. It is no part of the client digest.
	DenyPrivileged bool
}

// Register adds the flags to fs, with the defaults as values.
func (w *Controller) Register(fs *flag.FlagSet) {
	w.ClientArgs.Register(fs)
	w.Addressing.Register(fs)
	fs.Var(&w.RoutedNamespaces, "routed-namespaces", "comma separated namespaces whose pods are routed, the same list as the gateway, required")
	fs.StringVar(&w.Image, "image", "", "image of the injected client container, required")
	fs.StringVar(&w.TLSDir, "tls-dir", DefaultTLSDir, "directory with tls.crt and tls.key, reloaded on change")
	fs.StringVar(&w.Listen, "listen", DefaultWebhookListen, "address to serve HTTPS on")
	fs.BoolVar(&w.DenyPrivileged, "deny-privileged", true, "reject pods of routed namespaces with a privileged container or one that adds NET_ADMIN, SYS_ADMIN, ALL or (with a shared process namespace) SYS_PTRACE, which can lift the leak lock. Off leaves the NetworkPolicy as the only guard")
	fs.StringVar(&w.HealthListen, "health-listen", DefaultHealthListen, "address to serve the plain HTTP /healthz and /readyz probes on")
}

// ResolvedController holds the checked values of Controller.
type ResolvedController struct {
	// Flags is the raw flag struct.
	Flags Controller
	// Version is the version of the running binary, set by main. It is the client
	// version the digest covers.
	Version string
	ResolvedClientArgs
	Addr       addr.Config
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
	r.ResolvedClientArgs = w.ClientArgs.resolve(&errs)
	r.Addr = w.Addressing.resolve(r.LocalCIDRs, &errs)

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

	if w.Image == "" {
		errs.addf("-image is required")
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
