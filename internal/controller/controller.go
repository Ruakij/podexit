// SPDX-License-Identifier: GPL-3.0-only

// Package controller runs the podexit controller: the admission webhook that
// injects the client sidecar and the eviction of pods whose sidecar is stale. Both
// resolve the gateway Service through cluster DNS, so the controller holds no
// Service RBAC for it and no cache of the cluster IPs. At startup it checks that the
// tunnel prefixes overlap no network of the cluster.
package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/certs"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/control"
	"github.com/Ruakij/podexit/internal/inject"
	"github.com/Ruakij/podexit/internal/webhook"
)

// cacheSyncTimeout is how long the pod caches may take to sync before the controller
// logs an error.
const cacheSyncTimeout = 30 * time.Second

// lookupFunc resolves a name to its addresses, the way net.Resolver.LookupNetIP
// does for "ip".
type lookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// fetchFunc asks the gateway behind hostport for its configuration.
type fetchFunc func(ctx context.Context, hostport string) (control.Config, error)

// Run serves the controller until ctx ends.
func Run(ctx context.Context, cfg *config.ResolvedController) error {
	ic := inject.Config{Shared: cfg.Flags.Shared, Version: cfg.Version, Addr: cfg.Addr}
	if err := ic.Validate(); err != nil {
		return fmt.Errorf("controller: %w", err)
	}
	g := &gateway{
		service: cfg.Flags.GatewayService,
		digest:  ic.ConfigDigest(),
		lookup:  netLookup,
		fetch:   func(ctx context.Context, hp string) (control.Config, error) { return control.Fetch(ctx, hp) },
	}
	tr := &tracker{now: time.Now}
	hooks := webhook.Hooks{Resolve: g.clusterIPs, Ready: g.ready, Observe: func(d string) { tr.observe(d) }}

	rc, err := restConfig(cfg.Flags.Kubeconfig)
	if err != nil {
		return fmt.Errorf("controller: kubernetes client: %w", err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return fmt.Errorf("controller: kubernetes client: %w", err)
	}
	self := cfg.Flags.TLSMode == config.TLSModeSelf
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup

	// A tunnel prefix that overlaps the cluster would misroute traffic of every routed
	// pod, so the controller refuses to inject sidecars and exits instead. The probes
	// are served meanwhile: /healthz answers, /readyz fails until the check has
	// passed. A slow API server so does not restart the controller before the check
	// can finish.
	startup := newStartupCheck()
	hooks.Gate = startup.gate
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := checkOverlap(ctx, cs, cfg, resolvConf)
		if err != nil && ctx.Err() == nil {
			cancel()
		}
		startup.finish(err)
	}()

	if self {
		// Every replica keeps the certificate, leader or not: each one serves it, and
		// the Secret and the webhook configurations are written idempotently.
		ns, err := orPodNamespace(cfg.Flags.TLSNamespace)
		if err != nil {
			return fmt.Errorf("controller: secret namespace: %w (set -tls-namespace)", err)
		}
		m := &certs.Manager{
			Client:         cs,
			Namespace:      ns,
			SecretName:     cfg.Flags.TLSSecret,
			DNSNames:       cfg.Flags.TLSDNSNames,
			WebhookConfigs: cfg.Flags.WebhookConfigs,
		}
		hooks.Certificate = m.Certificate
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.Run(ctx)
		}()
	}

	if cfg.Flags.EvictStale {
		lc, err := newLeaseConfig(cfg.Flags.LeaseNamespace, cfg.Flags.LeaseName)
		if err != nil {
			return fmt.Errorf("controller: %w", err)
		}
		pods := newPodWatch(cs, cfg.Namespaces)
		pods.start(ctx)
		e := &evictor{inject: ic, gw: g, tracker: tr, pods: pods.list, evict: evictFunc(cs), window: cfg.EvictWindow, bypassed: map[string]bool{}, reported: map[string]bool{}}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !startup.wait(ctx) || !pods.waitSynced(ctx, cacheSyncTimeout) {
				return
			}
			// Only the replica that holds the Lease evicts, so the pace of one eviction
			// per interval holds for the cluster.
			if err := lead(ctx, cs, lc, func(ctx context.Context) { e.loop(ctx, cfg.Flags.EvictInterval) }); err != nil {
				klog.ErrorS(err, "eviction stops")
			}
		}()
	}
	err = webhook.Run(ctx, cfg, hooks)
	cancel()
	wg.Wait()
	if cerr := startup.failure(); cerr != nil && !errors.Is(cerr, context.Canceled) {
		return fmt.Errorf("controller: %w", cerr)
	}
	return err
}

// startupCheck is the state of the startup overlap check.
type startupCheck struct {
	done chan struct{}
	mu   sync.Mutex
	err  error
}

func newStartupCheck() *startupCheck { return &startupCheck{done: make(chan struct{})} }

// finish records the result of the check. A nil err opens the gate.
func (c *startupCheck) finish(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
	close(c.done)
}

// gate returns nil once the check has passed.
func (c *startupCheck) gate() error {
	select {
	case <-c.done:
		if err := c.failure(); err != nil {
			return fmt.Errorf("the startup check failed: %w", err)
		}
		return nil
	default:
		return errors.New("the startup check has not passed yet")
	}
}

// wait returns true once the check has passed and false when it failed or ctx ended.
func (c *startupCheck) wait(ctx context.Context) bool {
	select {
	case <-c.done:
		return c.failure() == nil
	case <-ctx.Done():
		return false
	}
}

func (c *startupCheck) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func restConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	return rest.InClusterConfig()
}

// gateway is the view of the gateway Deployment: the cluster IPs of its Service
// and the configuration it serves.
type gateway struct {
	// service is the fully qualified name of the gateway Service.
	service string
	// digest is the configDigest of this controller.
	digest string
	lookup lookupFunc
	fetch  fetchFunc
}

// netLookup resolves through the cluster DNS of the pod. It keeps no cache.
var netLookup = familyLookup(&net.Resolver{PreferGo: true, StrictErrors: true})

// familyLookup asks for A and AAAA in two lookups. A combined lookup returns the
// addresses of one family and no error when the other query fails with SERVFAIL, so
// the controller would take a partial answer for the whole Service and render a
// digest without the other family. Here only "no such record" (NODATA or NXDOMAIN)
// counts as an empty family, which a Service of one family has. Any other error
// fails the lookup.
func familyLookup(r *net.Resolver) lookupFunc {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, network := range []string{"ip4", "ip6"} {
			got, err := r.LookupNetIP(ctx, network, host)
			if err != nil {
				var de *net.DNSError
				if errors.As(err, &de) && de.IsNotFound {
					continue
				}
				return nil, fmt.Errorf("lookup %s: %w", network, err)
			}
			out = append(out, got...)
		}
		return out, nil
	}
}

// clusterIPs resolves the gateway Service, A and AAAA, to the sorted cluster IPs. An
// empty answer is an error.
func (g *gateway) clusterIPs(ctx context.Context) ([]netip.Addr, error) {
	name := g.service
	if !strings.HasSuffix(name, ".") {
		// A fully qualified name skips the search list of the pod.
		name += "."
	}
	got, err := g.lookup(ctx, name)
	if err != nil {
		return nil, err
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range got {
		a = a.Unmap().WithZone("")
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no address")
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out, nil
}

// ready returns nil while the gateway answers with the configDigest of this
// controller. A gateway of another configuration serves sidecars that do not fit
// the ones this controller renders.
func (g *gateway) ready(ctx context.Context) error {
	cfg, err := g.fetch(ctx, net.JoinHostPort(strings.TrimSuffix(g.service, "."), strconv.Itoa(control.Port)))
	if err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	if cfg.ConfigDigest != g.digest {
		return fmt.Errorf("gateway configDigest %s differs from the controller one %s", cfg.ConfigDigest, g.digest)
	}
	return nil
}

// tracker knows since when the controller renders the current pod digest.
type tracker struct {
	now    func() time.Time
	mu     sync.Mutex
	digest string
	since  time.Time
}

// observe records a pod digest the controller renders and returns the time it first
// saw it. A change of the digest restarts the time.
func (t *tracker) observe(digest string) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	if digest != t.digest || t.since.IsZero() {
		t.digest, t.since = digest, t.now()
	}
	return t.since
}
