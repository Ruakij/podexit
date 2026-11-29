// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"fmt"
	"net/netip"
	"net/url"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/klog/v2"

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
// platform and the Kubernetes client. The client only reads pods.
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
	return deps, nil
}
