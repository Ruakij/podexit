// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/apiserver"
	"github.com/Ruakij/podexit/internal/config"
)

// restConfig is the kubeconfig if one is given, the in-cluster configuration
// otherwise.
func restConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	return rest.InClusterConfig()
}

// apiServerAddrs returns the IP of the API server host. A host name is not
// resolved, so the routing check skips it.
func apiServerAddrs(host string) []netip.Addr {
	u, err := url.Parse(host)
	if err != nil || u.Hostname() == "" {
		u = &url.URL{Host: host}
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		klog.InfoS("the API server address is a name, its route is not checked", "host", host)
		return nil
	}
	return []netip.Addr{a.Unmap()}
}

// newSystemDeps builds the dependencies of a real gateway: the kernel parts of the
// platform and the Kubernetes client. The client reads pods and the API server addresses.
func newSystemDeps(cfg *config.ResolvedGateway) (Deps, error) {
	rc, err := restConfig(cfg.Flags.Kubeconfig)
	if err != nil {
		return Deps{}, fmt.Errorf("kubernetes client: %w", err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return Deps{}, fmt.Errorf("kubernetes client: %w", err)
	}
	deps, err := systemDeps(cfg)
	if err != nil {
		return Deps{}, err
	}
	deps.Clientset = cs
	deps.APIServers = apiServerAddrs(rc.Host)
	deps.DiscoverAPIServers = func(ctx context.Context) ([]netip.Addr, error) {
		// A dialer of its own keeps the client out of the shared transport cache, so
		// its connection, which starts before the table is loaded, is not reused by
		// the informer.
		dc := rest.CopyConfig(rc)
		dc.Dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
		dcs, err := kubernetes.NewForConfig(dc)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return apiserver.Addrs(ctx, dcs)
	}
	return deps, nil
}
