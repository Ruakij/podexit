// SPDX-License-Identifier: GPL-3.0-only

package config

import (
	"flag"
	"net"
	"net/netip"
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
	// DefaultTLSDir holds tls.crt and tls.key of the serving certificate, for example the
	// mounted kubernetes.io/tls Secret.
	DefaultTLSDir = "/etc/podexit/tls"

	// TLSModeFiles serves the pair in TLSDir. TLSModeSelf keeps a Secret with a
	// self-signed CA and a serving certificate, see package certs.
	TLSModeFiles = "files"
	TLSModeSelf  = "self"
)

// Controller is the flag set of `podexit controller`.
type Controller struct {
	Shared

	RoutedNamespaces List
	TLSMode          string
	TLSDir           string
	// TLSSecret, TLSNamespace, TLSDNSNames and WebhookConfigs apply to TLSModeSelf: the
	// Secret that holds the CA and the serving certificate (the namespace of the service
	// account if TLSNamespace is empty), the names the certificate covers, and the
	// MutatingWebhookConfigurations that get the CA bundle.
	TLSSecret      string
	TLSNamespace   string
	TLSDNSNames    List
	WebhookConfigs List
	Listen         string
	// HealthListen serves /healthz and /readyz over plain HTTP for the kubelet.
	HealthListen string
	// DenyPrivileged rejects pods of routed namespaces that hold a container able to
	// lift the leak lock. It is no part of the digest.
	DenyPrivileged bool

	// EvictStale evicts the pods whose sidecar does not match the current
	// configuration, one per EvictInterval.
	EvictStale    bool
	EvictInterval time.Duration
	// EvictWindow is the daily UTC window, HH:MM-HH:MM, in which pods whose sidecar
	// still works with the gateway are evicted. Empty is any time.
	EvictWindow string
	// LeaseName and LeaseNamespace name the Lease that elects the replica that
	// evicts. The namespace is the one of the service account if empty.
	LeaseName      string
	LeaseNamespace string
	// PodCIDRIPv6, ServiceCIDRs, DNSKubernetes and APIServerCIDRs name networks of the
	// cluster for the startup check that the tunnel prefixes overlap none of them. The
	// check reads what it can from the cluster itself, these only add to it. Empty
	// DNSKubernetes takes the nameservers of the controller pod, and APIServerCIDRs
	// replaces the read of default/kubernetes.
	PodCIDRIPv6    string
	ServiceCIDRs   List
	DNSKubernetes  List
	APIServerCIDRs List
	// Kubeconfig is the client configuration of the API server, the in-cluster one if empty.
	Kubeconfig string
}

// Register adds the flags to fs, with the defaults as values.
func (w *Controller) Register(fs *flag.FlagSet) {
	w.Shared.Register(fs)
	fs.Var(&w.RoutedNamespaces, "routed-namespaces", "comma separated namespaces whose pods are routed, the same list as the gateway, required")
	fs.StringVar(&w.TLSMode, "tls-mode", TLSModeFiles, "files serves tls.crt and tls.key of -tls-dir, reloaded on change. self fills a Secret with a self-signed CA and the serving certificate, renews them and writes the CA into the -webhook-configs")
	fs.StringVar(&w.TLSDir, "tls-dir", DefaultTLSDir, "directory with tls.crt and tls.key, reloaded on change (-tls-mode files)")
	fs.StringVar(&w.TLSSecret, "tls-secret", "podexit-controller-self-tls", "Secret of the CA and the serving certificate (-tls-mode self), created by the chart and filled by the controller")
	fs.StringVar(&w.TLSNamespace, "tls-namespace", "", "namespace of the Secret, the namespace of the service account if empty (-tls-mode self)")
	fs.Var(&w.TLSDNSNames, "tls-dns-names", "comma separated DNS names of the webhook Service the serving certificate covers, required with -tls-mode self")
	fs.Var(&w.WebhookConfigs, "webhook-configs", "comma separated MutatingWebhookConfigurations that get the CA bundle, required with -tls-mode self")
	fs.StringVar(&w.Listen, "listen", DefaultControllerListen, "address to serve HTTPS on")
	fs.BoolVar(&w.DenyPrivileged, "deny-privileged", true, "reject pods of routed namespaces with a privileged container or one that adds NET_ADMIN, SYS_ADMIN, ALL or (with a shared process namespace) SYS_PTRACE, which can lift the leak lock. Off leaves the NetworkPolicy as the only guard")
	fs.BoolVar(&w.EvictStale, "evict-stale", true, "evict pods with a stale sidecar, one at a time")
	fs.DurationVar(&w.EvictInterval, "evict-interval", 30*time.Second, "minimum time between two evictions")
	fs.StringVar(&w.EvictWindow, "evict-window", "", "daily UTC window HH:MM-HH:MM, may cross midnight, in which pods with a stale sidecar that still works with the gateway are evicted, any time if empty. Pods that cannot work with the gateway are evicted at any time")
	fs.StringVar(&w.LeaseName, "lease-name", "podexit-controller", "name of the Lease that elects the replica that evicts")
	fs.StringVar(&w.LeaseNamespace, "lease-namespace", "", "namespace of the Lease, the namespace of the service account if empty")
	fs.StringVar(&w.PodCIDRIPv6, "pod-cidr-ipv6", "", "cluster pod CIDR of IPv6, no tunnel prefix may overlap it; optional")
	fs.Var(&w.ServiceCIDRs, "service-cidr", "comma separated service CIDRs, no tunnel prefix may overlap them; optional, the ServiceCIDR objects of the cluster are read as well")
	fs.Var(&w.DNSKubernetes, "dns-kubernetes", "comma separated kube-dns addresses, no tunnel prefix may overlap them, the nameservers of the controller pod if empty")
	fs.Var(&w.APIServerCIDRs, "api-server-cidrs", "comma separated CIDRs of the API server, no tunnel prefix may overlap them, read from default/kubernetes at startup if empty")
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
	// EvictWindow is the parsed -evict-window.
	EvictWindow Window
	// PodCIDRIPv6 is the parsed -pod-cidr-ipv6, the zero prefix if unset.
	PodCIDRIPv6 netip.Prefix
	// ServiceCIDRs, DNSKubernetes and APIServerCIDRs are the parsed flags.
	ServiceCIDRs   []netip.Prefix
	DNSKubernetes  []netip.Addr
	APIServerCIDRs []netip.Prefix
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
	r.PodCIDRIPv6 = parsePodCIDRIPv6(w.PodCIDRIPv6, &errs)
	r.ServiceCIDRs = parsePrefixes("service-cidr", w.ServiceCIDRs, &errs)
	r.DNSKubernetes = parseAddrs("dns-kubernetes", w.DNSKubernetes, &errs)
	r.APIServerCIDRs = parsePrefixes("api-server-cidrs", w.APIServerCIDRs, &errs)

	if w.EvictStale && w.EvictInterval <= 0 {
		errs.addf("-evict-interval %s: must be positive while -evict-stale is on", w.EvictInterval)
	}
	if win, err := ParseWindow(w.EvictWindow); err != nil {
		errs.addf("-evict-window %q: %w", w.EvictWindow, err)
	} else {
		r.EvictWindow = win
	}
	if msgs := validation.IsDNS1123Subdomain(w.LeaseName); w.EvictStale && len(msgs) > 0 {
		errs.addf("-lease-name %q is not a name: %s", w.LeaseName, strings.Join(msgs, ", "))
	}
	if w.LeaseNamespace != "" {
		if msgs := validation.IsDNS1123Label(w.LeaseNamespace); len(msgs) > 0 {
			errs.addf("-lease-namespace %q is not a namespace name: %s", w.LeaseNamespace, strings.Join(msgs, ", "))
		}
	}
	switch w.TLSMode {
	case TLSModeFiles:
		if w.TLSDir == "" {
			errs.addf("-tls-dir must not be empty")
		}
	case TLSModeSelf:
		w.validateSelfTLS(&errs)
	default:
		errs.addf("-tls-mode %q: want %s or %s", w.TLSMode, TLSModeFiles, TLSModeSelf)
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

func (w Controller) validateSelfTLS(errs *errList) {
	if msgs := validation.IsDNS1123Subdomain(w.TLSSecret); len(msgs) > 0 {
		errs.addf("-tls-secret %q is not a name: %s", w.TLSSecret, strings.Join(msgs, ", "))
	}
	if w.TLSNamespace != "" {
		if msgs := validation.IsDNS1123Label(w.TLSNamespace); len(msgs) > 0 {
			errs.addf("-tls-namespace %q is not a namespace name: %s", w.TLSNamespace, strings.Join(msgs, ", "))
		}
	}
	if len(w.TLSDNSNames) == 0 {
		errs.addf("-tls-dns-names is required with -tls-mode %s", TLSModeSelf)
	}
	for _, n := range w.TLSDNSNames {
		if msgs := validation.IsDNS1123Subdomain(n); len(msgs) > 0 {
			errs.addf("-tls-dns-names entry %q is not a DNS name: %s", n, strings.Join(msgs, ", "))
		}
	}
	if len(w.WebhookConfigs) == 0 {
		errs.addf("-webhook-configs is required with -tls-mode %s", TLSModeSelf)
	}
	for _, n := range w.WebhookConfigs {
		if msgs := validation.IsDNS1123Subdomain(n); len(msgs) > 0 {
			errs.addf("-webhook-configs entry %q is not a name: %s", n, strings.Join(msgs, ", "))
		}
	}
}
