// SPDX-License-Identifier: GPL-3.0-only

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/apiserver"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/resolv"
)

// resolvConf is the file the nameservers of the controller pod come from.
const resolvConf = "/etc/resolv.conf"

// apiCallTimeout bounds each API call of the check.
const apiCallTimeout = 10 * time.Second

// The check retries a failed read of the cluster until retryTimeout, since the API
// server may be unreachable while the cluster starts. They are variables for the tests.
var (
	retryInterval = 5 * time.Second
	retryTimeout  = 2 * time.Minute
)

// errOverlap marks a tunnel prefix that overlaps the cluster. No retry changes it.
var errOverlap = errors.New("the tunnel prefixes overlap the cluster, change them or the cluster")

// claim is a network of the cluster, named for the error message.
type claim struct {
	what string
	p    netip.Prefix
}

func hostClaim(what string, a netip.Addr) claim {
	return claim{what: what, p: netip.PrefixFrom(a, a.BitLen())}
}

// checkOverlap fails when a tunnel prefix overlaps a network the cluster uses: a pod
// network, a service network, a node address, the API server, the cluster DNS or a
// local CIDR. A tunnel address inside one of them would be taken for a cluster
// address and routed over the pod network, or the other way round. The check runs
// once at startup, so a cluster that changes later is not watched.
//
// An overlap ends the check at once. Any failed read is retried until retryTimeout, then
// reported, a refused one (RBAC) included: on a fresh install the authorizer may not
// see the ClusterRoleBinding yet.
//
// Every overlap is reported, each naming both ranges. A failed read of the cluster
// is an error as well, since the check would otherwise pass without having looked.
func checkOverlap(ctx context.Context, cs kubernetes.Interface, cfg *config.ResolvedController, resolvConfPath string) error {
	var last error
	err := wait.PollUntilContextTimeout(ctx, retryInterval, retryTimeout, true, func(ctx context.Context) (bool, error) {
		err := checkOverlapOnce(ctx, cs, cfg, resolvConfPath)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, errOverlap):
			return false, err
		}
		last = err
		klog.ErrorS(err, "the overlap check could not read the cluster, retrying", "after", retryInterval)
		return false, nil
	})
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil && last != nil && !errors.Is(err, errOverlap) {
		return fmt.Errorf("read the cluster for the overlap check: %w", last)
	}
	return err
}

func checkOverlapOnce(ctx context.Context, cs kubernetes.Interface, cfg *config.ResolvedController, resolvConfPath string) error {
	var tunnels []claim
	if p := cfg.Addr.TunnelIPv4; p.IsValid() {
		tunnels = append(tunnels, claim{"-tunnel-ipv4", p})
	}
	if p := cfg.Addr.TunnelIPv6; p.IsValid() {
		tunnels = append(tunnels, claim{"-tunnel-ipv6", p})
	}
	cluster, err := clusterClaims(ctx, cs, cfg, resolvConfPath)
	if err != nil {
		return err
	}
	var errs []error
	for _, t := range tunnels {
		for _, c := range cluster {
			if t.p.Overlaps(c.p) {
				errs = append(errs, fmt.Errorf("%s %s overlaps %s %s", t.what, t.p, c.what, c.p))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("%w: %w", errOverlap, err)
	}
	return nil
}

// clusterClaims collects the networks of the cluster: the flags first, then what the
// API server and the resolv.conf of the pod tell.
func clusterClaims(ctx context.Context, cs kubernetes.Interface, cfg *config.ResolvedController, resolvConfPath string) ([]claim, error) {
	var out []claim
	add := func(what string, ps ...netip.Prefix) {
		for _, p := range ps {
			if p.IsValid() {
				out = append(out, claim{what, p})
			}
		}
	}
	add("-pod-cidr-ipv4", cfg.Addr.PodCIDRIPv4)
	add("-pod-cidr-ipv6", cfg.PodCIDRIPv6)
	add("-service-cidr", cfg.ServiceCIDRs...)
	add("-local-cidrs entry", cfg.LocalCIDRs...)

	nodes, err := nodeClaims(ctx, cs)
	if err != nil {
		return nil, err
	}
	out = append(out, nodes...)

	svc, err := serviceCIDRClaims(ctx, cs)
	if err != nil {
		return nil, err
	}
	out = append(out, svc...)

	if len(cfg.APIServerCIDRs) > 0 {
		add("-api-server-cidrs entry", cfg.APIServerCIDRs...)
	} else {
		addrs, err := apiserver.Addrs(ctx, cs)
		if err != nil {
			return nil, fmt.Errorf("read the API server addresses: %w%s", err, rbacHint(err))
		}
		for _, a := range addrs {
			out = append(out, hostClaim("API server address", a))
		}
	}

	dns := cfg.DNSKubernetes
	if len(dns) == 0 {
		var err error
		if dns, err = readNameservers(resolvConfPath); err != nil {
			// The nameservers only add to the check, and the pod may use a DNS policy
			// that has none.
			klog.InfoS("the nameservers of the controller pod are not checked against the tunnel prefixes", "err", err)
		}
	}
	for _, a := range dns {
		out = append(out, hostClaim("cluster DNS server", a))
	}
	return out, nil
}

func readNameservers(path string) ([]netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return resolv.Parse(f)
}

// nodeClaims returns the pod CIDRs and the addresses of every node.
func nodeClaims(ctx context.Context, cs kubernetes.Interface) ([]claim, error) {
	ctx, cancel := context.WithTimeout(ctx, apiCallTimeout)
	defer cancel()
	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w%s", err, rbacHint(err))
	}
	var out []claim
	for _, n := range nodes.Items {
		for _, s := range n.Spec.PodCIDRs {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, claim{fmt.Sprintf("pod CIDR of node %s", n.Name), p})
			}
		}
		for _, na := range n.Status.Addresses {
			if na.Type != corev1.NodeInternalIP && na.Type != corev1.NodeExternalIP {
				continue
			}
			if a, err := netip.ParseAddr(na.Address); err == nil {
				out = append(out, hostClaim(fmt.Sprintf("address of node %s", n.Name), a.Unmap()))
			}
		}
	}
	return out, nil
}

// serviceCIDRClaims returns the ServiceCIDR objects. A cluster without the API
// (before Kubernetes 1.33 it is a beta API, off by default) has none, and its
// service network comes from -service-cidr and the ClusterIP of default/kubernetes.
func serviceCIDRClaims(ctx context.Context, cs kubernetes.Interface) ([]claim, error) {
	ctx, cancel := context.WithTimeout(ctx, apiCallTimeout)
	defer cancel()
	list, err := cs.NetworkingV1().ServiceCIDRs().List(ctx, metav1.ListOptions{})
	if apierrors.IsNotFound(err) {
		klog.InfoS("the cluster serves no ServiceCIDR objects, the service networks come from -service-cidr and default/kubernetes")
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list servicecidrs: %w%s", err, rbacHint(err))
	}
	var out []claim
	for _, sc := range list.Items {
		for _, s := range sc.Spec.CIDRs {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, claim{fmt.Sprintf("ServiceCIDR %s", sc.Name), p})
			}
		}
	}
	return out, nil
}

// rbacHint names the permissions the check needs when the API server refuses one.
func rbacHint(err error) string {
	if !apierrors.IsForbidden(err) {
		return ""
	}
	return " (the controller service account needs list on nodes and servicecidrs.networking.k8s.io cluster-wide, and get on the Service and the EndpointSlice kubernetes in the namespace default unless -api-server-cidrs is set)"
}
