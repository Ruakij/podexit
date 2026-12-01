// SPDX-License-Identifier: GPL-3.0-only

// Package apiserver finds the addresses the API server is reached on from inside
// the cluster: the ClusterIPs of default/kubernetes and the endpoints behind them.
package apiserver

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// Namespace and Name identify the Service and the EndpointSlice of the API server.
	Namespace = "default"
	Name      = "kubernetes"

	// callTimeout bounds each read, so an API server that accepts the connection and
	// never answers cannot hold the caller.
	callTimeout = 10 * time.Second
)

// Addrs returns the ClusterIPs of the kubernetes Service and the addresses of its
// endpoints, sorted and without duplicates. Which of the two a pod connects to
// depends on the CNI: kube-proxy translates the ClusterIP outside the pod network
// namespace, a socket level load balancer inside it. Both are returned.
func Addrs(ctx context.Context, cs kubernetes.Interface) ([]netip.Addr, error) {
	svcCtx, cancelSvc := context.WithTimeout(ctx, callTimeout)
	defer cancelSvc()
	svc, err := cs.CoreV1().Services(Namespace).Get(svcCtx, Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("read service %s/%s: %w", Namespace, Name, err)
	}
	epsCtx, cancelEps := context.WithTimeout(ctx, callTimeout)
	defer cancelEps()
	eps, err := cs.DiscoveryV1().EndpointSlices(Namespace).Get(epsCtx, Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("read endpointslice %s/%s: %w", Namespace, Name, err)
	}
	var raw []string
	raw = append(raw, svc.Spec.ClusterIPs...)
	if len(raw) == 0 && svc.Spec.ClusterIP != "" {
		raw = append(raw, svc.Spec.ClusterIP)
	}
	for _, e := range eps.Endpoints {
		raw = append(raw, e.Addresses...)
	}
	var out []netip.Addr
	for _, s := range raw {
		a, err := netip.ParseAddr(s)
		if err != nil {
			// A headless Service has the ClusterIP "None".
			continue
		}
		out = append(out, a.Unmap())
	}
	slices.SortFunc(out, netip.Addr.Compare)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("service %s/%s has no address", Namespace, Name)
	}
	return out, nil
}
