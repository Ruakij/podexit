// SPDX-License-Identifier: GPL-3.0-only

package controller

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/Ruakij/podexit/internal/config"
)

func overlapCluster(extra ...runtime.Object) *fake.Clientset {
	return overlapClusterAt("192.168.1.10", extra...)
}

func overlapClusterAt(endpoint string, extra ...runtime.Object) *fake.Clientset {
	objs := []runtime.Object{
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.43.0.1"},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
			Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{endpoint}}},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
			Spec:       corev1.NodeSpec{PodCIDRs: []string{"10.42.0.0/24"}},
			Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
				{Type: corev1.NodeInternalIP, Address: "192.168.1.10"},
				{Type: corev1.NodeHostName, Address: "n1"},
			}},
		},
		&networkingv1.ServiceCIDR{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes"},
			Spec:       networkingv1.ServiceCIDRSpec{CIDRs: []string{"10.43.0.0/16"}},
		},
	}
	return fake.NewSimpleClientset(append(objs, extra...)...)
}

func overlapConfig(t *testing.T, mutate func(*config.ResolvedController)) *config.ResolvedController {
	t.Helper()
	cfg := &config.ResolvedController{}
	cfg.Addr.TunnelIPv4 = netip.MustParsePrefix("198.18.0.0/15")
	cfg.Addr.TunnelIPv6 = netip.MustParsePrefix("fdd1:f776:87a9::/64")
	cfg.Addr.PodCIDRIPv4 = netip.MustParsePrefix("10.42.0.0/16")
	if mutate != nil {
		mutate(cfg)
	}
	return cfg
}

func resolvFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckOverlapAccepts(t *testing.T) {
	cfg := overlapConfig(t, func(c *config.ResolvedController) {
		c.LocalCIDRs = []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("192.168.1.0/24")}
		c.ServiceCIDRs = []netip.Prefix{netip.MustParsePrefix("10.43.0.0/16")}
	})
	err := checkOverlap(context.Background(), overlapCluster(), cfg, resolvFile(t, "nameserver 10.43.0.10\n"))
	if err != nil {
		t.Fatal(err)
	}
}

func TestCheckOverlapNames(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*config.ResolvedController)
		extra  []runtime.Object
		// endpoint is the address of the API server, 192.168.1.10 if empty.
		endpoint string
		resolv   string
		want     []string
	}{
		{
			name:   "pod CIDR flag",
			mutate: func(c *config.ResolvedController) { c.Addr.PodCIDRIPv4 = netip.MustParsePrefix("198.18.0.0/16") },
			want:   []string{"-tunnel-ipv4 198.18.0.0/15", "-pod-cidr-ipv4 198.18.0.0/16"},
		},
		{
			name:   "IPv6 pod CIDR flag",
			mutate: func(c *config.ResolvedController) { c.PodCIDRIPv6 = netip.MustParsePrefix("fdd1:f776::/32") },
			want:   []string{"-tunnel-ipv6 fdd1:f776:87a9::/64", "-pod-cidr-ipv6 fdd1:f776::/32"},
		},
		{
			name: "local CIDR",
			mutate: func(c *config.ResolvedController) {
				c.LocalCIDRs = []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}
			},
			want: []string{"-tunnel-ipv4 198.18.0.0/15", "-local-cidrs entry 198.19.0.0/16"},
		},
		{
			name: "service CIDR flag",
			mutate: func(c *config.ResolvedController) {
				c.ServiceCIDRs = []netip.Prefix{netip.MustParsePrefix("198.18.4.0/24")}
			},
			want: []string{"-tunnel-ipv4 198.18.0.0/15", "-service-cidr 198.18.4.0/24"},
		},
		{
			name: "node pod CIDR",
			extra: []runtime.Object{&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "n2"},
				Spec:       corev1.NodeSpec{PodCIDRs: []string{"198.18.7.0/24", "fdd1:f776:87a9::/80"}},
			}},
			want: []string{"-tunnel-ipv4 198.18.0.0/15", "pod CIDR of node n2 198.18.7.0/24", "pod CIDR of node n2 fdd1:f776:87a9::/80"},
		},
		{
			name: "node address",
			extra: []runtime.Object{&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "n3"},
				Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeExternalIP, Address: "198.19.1.1"}}},
			}},
			want: []string{"address of node n3 198.19.1.1/32"},
		},
		{
			name: "ServiceCIDR object",
			extra: []runtime.Object{&networkingv1.ServiceCIDR{
				ObjectMeta: metav1.ObjectMeta{Name: "extra"},
				Spec:       networkingv1.ServiceCIDRSpec{CIDRs: []string{"198.18.128.0/20"}},
			}},
			want: []string{"ServiceCIDR extra 198.18.128.0/20"},
		},
		{
			name: "API server flag",
			mutate: func(c *config.ResolvedController) {
				c.APIServerCIDRs = []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}
			},
			want: []string{"-api-server-cidrs entry 198.18.0.1/32"},
		},
		{
			name:     "API server endpoint",
			endpoint: "198.18.9.9",
			want:     []string{"API server address 198.18.9.9/32"},
		},
		{
			name:   "DNS server",
			resolv: "nameserver 198.19.0.10\n",
			want:   []string{"cluster DNS server 198.19.0.10/32"},
		},
		{
			name: "DNS flag",
			mutate: func(c *config.ResolvedController) {
				c.DNSKubernetes = []netip.Addr{netip.MustParseAddr("fdd1:f776:87a9::53")}
			},
			want: []string{"-tunnel-ipv6 fdd1:f776:87a9::/64", "cluster DNS server fdd1:f776:87a9::53/128"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ep := tt.endpoint
			if ep == "" {
				ep = "192.168.1.10"
			}
			cs := overlapClusterAt(ep, tt.extra...)
			resolv := tt.resolv
			if resolv == "" {
				resolv = "nameserver 10.43.0.10\n"
			}
			err := checkOverlap(context.Background(), cs, overlapConfig(t, tt.mutate), resolvFile(t, resolv))
			if err == nil {
				t.Fatal("want an overlap error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q misses %q", err, w)
				}
			}
		})
	}
}

func TestCheckOverlapAPIServerFlagSkipsDiscovery(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("get", "services", func(k8stesting.Action) (bool, runtime.Object, error) {
		t.Error("the Service is read although -api-server-cidrs is set")
		return false, nil, nil
	})
	cfg := overlapConfig(t, func(c *config.ResolvedController) {
		c.APIServerCIDRs = []netip.Prefix{netip.MustParsePrefix("10.43.0.1/32")}
	})
	if err := checkOverlap(context.Background(), cs, cfg, resolvFile(t, "")); err != nil {
		t.Fatal(err)
	}
}

func TestCheckOverlapWithoutServiceCIDRAPI(t *testing.T) {
	cs := overlapCluster()
	cs.PrependReactor("list", "servicecidrs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "networking.k8s.io", Resource: "servicecidrs"}, "")
	})
	if err := checkOverlap(context.Background(), cs, overlapConfig(t, nil), resolvFile(t, "nameserver 10.43.0.10\n")); err != nil {
		t.Fatal(err)
	}
}

func TestCheckOverlapForbidden(t *testing.T) {
	fastRetry(t, 50*time.Millisecond)
	for _, resource := range []string{"nodes", "servicecidrs", "services"} {
		t.Run(resource, func(t *testing.T) {
			cs := overlapCluster()
			cs.PrependReactor("*", resource, func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: resource}, "", nil)
			})
			err := checkOverlap(context.Background(), cs, overlapConfig(t, nil), resolvFile(t, ""))
			if err == nil || !strings.Contains(err.Error(), "needs list on nodes") {
				t.Errorf("err = %v, want the RBAC hint", err)
			}
		})
	}
}

func fastRetry(t *testing.T, timeout time.Duration) {
	t.Helper()
	oi, ot := retryInterval, retryTimeout
	t.Cleanup(func() { retryInterval, retryTimeout = oi, ot })
	retryInterval, retryTimeout = time.Millisecond, timeout
}

func TestCheckOverlapRetriesTransientErrors(t *testing.T) {
	fastRetry(t, 5*time.Second)
	cs := overlapCluster()
	failures := 0
	cs.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if failures < 3 {
			failures++
			return true, nil, errors.New("connection refused")
		}
		return false, nil, nil
	})
	if err := checkOverlap(context.Background(), cs, overlapConfig(t, nil), resolvFile(t, "nameserver 10.43.0.10\n")); err != nil {
		t.Fatalf("err = %v, want the check to pass after the API server answers", err)
	}
	if failures != 3 {
		t.Errorf("failures = %d, want 3", failures)
	}
}

func TestCheckOverlapGivesUpOnTransientErrors(t *testing.T) {
	fastRetry(t, 50*time.Millisecond)
	cs := overlapCluster()
	calls := 0
	cs.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		calls++
		return true, nil, errors.New("connection refused")
	})
	err := checkOverlap(context.Background(), cs, overlapConfig(t, nil), resolvFile(t, ""))
	if err == nil || !strings.Contains(err.Error(), "connection refused") || calls < 2 {
		t.Errorf("err = %v after %d reads, want the last read error after retries", err, calls)
	}
}

// A refused read is retried, since a fresh ClusterRoleBinding may not be visible to the
// authorizer yet.
func TestCheckOverlapRetriesForbidden(t *testing.T) {
	fastRetry(t, 5*time.Second)
	cs := overlapCluster()
	refused := 0
	cs.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if refused < 3 {
			refused++
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "", nil)
		}
		return false, nil, nil
	})
	if err := checkOverlap(context.Background(), cs, overlapConfig(t, nil), resolvFile(t, "nameserver 10.43.0.10\n")); err != nil {
		t.Fatalf("err = %v, want the check to pass once the read is allowed", err)
	}
	if refused != 3 {
		t.Errorf("refused = %d, want 3", refused)
	}
}

func TestCheckOverlapDoesNotRetryAnOverlap(t *testing.T) {
	fastRetry(t, 5*time.Second)
	calls := 0
	cs := overlapClusterAt("192.168.1.10")
	cs.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		calls++
		return false, nil, nil
	})
	cfg := overlapConfig(t, func(c *config.ResolvedController) {
		c.DNSKubernetes = []netip.Addr{netip.MustParseAddr("fdd1:f776:87a9::53")}
	})
	err := checkOverlap(context.Background(), cs, cfg, resolvFile(t, ""))
	if !errors.Is(err, errOverlap) || calls != 1 {
		t.Errorf("err = %v after %d reads, want one read and errOverlap", err, calls)
	}
}
