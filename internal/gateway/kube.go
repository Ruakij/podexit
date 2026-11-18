// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/config"
)

const eventComponent = "podexit-gateway"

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
// platform, the Kubernetes client and the webhook digest client.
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
	closeSystem := deps.Close
	fail := func(err error) (Deps, error) {
		closeSystem()
		return Deps{}, err
	}
	deps.Clientset = cs
	deps.APIServers = apiServerAddrs(rc.Host)
	if cfg.Flags.EvictStale {
		ca, err := os.ReadFile(cfg.Flags.WebhookCA)
		if err != nil {
			return fail(fmt.Errorf("read -webhook-ca: %w", err))
		}
		deps.Digest, err = NewDigestFunc(cfg.Flags.WebhookURL, ca)
		if err != nil {
			return fail(fmt.Errorf("-webhook-ca: %w", err))
		}
	}
	b := record.NewBroadcaster()
	b.StartRecordingToSink(&typedcorev1.EventSinkImpl{Interface: cs.CoreV1().Events("")})
	deps.Events = b.NewRecorder(scheme.Scheme, corev1.EventSource{Component: eventComponent})
	deps.Close = func() {
		b.Shutdown()
		closeSystem()
	}
	return deps, nil
}
