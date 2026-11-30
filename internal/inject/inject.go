// SPDX-License-Identifier: GPL-3.0-only

// Package inject renders what the controller adds to a routed pod: the client
// native sidecar, the dnsConfig, the dnsPolicy and the digest annotation. It does no
// I/O. The cluster IPs of the gateway Service are an input, the controller resolves
// them per admission.
package inject

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
)

const (
	// ContainerName is the name of the client sidecar.
	ContainerName = "podexit-client"

	// Binary is the path of the executable in the image. The probe runs it directly
	// because an exec probe does not go through the image entrypoint.
	Binary = "/podexit"

	// ndots is the resolver option the kubelet sets for ClusterFirst pods.
	ndots = "5"

	// Probe timing: the client may wait for a gateway that is not ready, and the
	// pod stays in its init phase meanwhile with the leak lock in place.
	probePeriodSeconds    = 1
	probeFailureThreshold = 300
	// The readiness probe takes the pod out of the Service endpoints within one
	// period of a closed tunnel (the client removes its ready file).
	readinessPeriodSeconds = 5

	podDigestLength = 16
)

// Config is everything the render depends on besides the pod.
type Config struct {
	// Shared are the flags of the gateway and the controller, which include the
	// client image.
	Shared config.Shared
	// Version is the podexit version of the client. It is part of the configDigest,
	// so a new release makes every sidecar stale.
	Version string
	// Addr gives the gateway tunnel addresses of the active families.
	Addr addr.Config
}

// Validate reports a configuration that cannot be rendered.
func (c Config) Validate() error {
	var errs []error
	if c.Version == "" {
		errs = append(errs, errors.New("version is empty"))
	}
	if len(c.Addr.Active()) == 0 {
		errs = append(errs, errors.New("no tunnel family is active"))
	}
	if c.Shared.GatewayService == "" {
		errs = append(errs, errors.New("gateway service is empty"))
	}
	if c.Shared.ClusterDomain == "" {
		errs = append(errs, errors.New("cluster domain is empty"))
	}
	if c.Shared.Image == "" {
		errs = append(errs, errors.New("image is empty"))
	}
	return errors.Join(errs...)
}

// ConfigDigest is the digest of the shared configuration and the version. The
// gateway publishes it, the controller compares it with its own, and the pod digest
// builds on it.
func (c Config) ConfigDigest() string { return c.Shared.Digest(c.Version) }

// Nameservers are the fixed gateway tunnel addresses of the active families, IPv4
// first.
func (c Config) Nameservers() []string {
	var ns []string
	for _, f := range c.Addr.Active() {
		ns = append(ns, c.Addr.Gateway(f).String())
	}
	return ns
}

// PodDigestInput is everything a sidecar was rendered from that is not the pod
// itself. A further per-pod input is one more field.
type PodDigestInput struct {
	// ConfigDigest is Config.ConfigDigest.
	ConfigDigest string
	// ClusterIPs are the cluster IPs of the gateway Service.
	ClusterIPs []netip.Addr
}

// PodDigest identifies the sidecar a pod gets for in: the controller stamps it on the
// pod and the eviction compares it with the one of the current inputs. The order of
// the cluster IPs does not matter.
func PodDigest(in PodDigestInput) string {
	ips := make([]string, 0, len(in.ClusterIPs))
	for _, a := range in.ClusterIPs {
		ips = append(ips, a.Unmap().String())
	}
	sort.Strings(ips)
	h := sha256.New()
	fmt.Fprintf(h, "configDigest:%d:%s\n", len(in.ConfigDigest), in.ConfigDigest)
	fmt.Fprintf(h, "clusterIPs:%d\n", len(ips))
	for _, ip := range ips {
		fmt.Fprintf(h, "%d:%s\n", len(ip), ip)
	}
	return hex.EncodeToString(h.Sum(nil))[:podDigestLength]
}

// PodDigest is the digest of the sidecar of a pod rendered for clusterIPs.
func (c Config) PodDigest(clusterIPs []netip.Addr) string {
	return PodDigest(PodDigestInput{ConfigDigest: c.ConfigDigest(), ClusterIPs: clusterIPs})
}

// GatewayIPsArg is the value of the -gateway-ips flag of the client for clusterIPs,
// in any order of them.
func GatewayIPsArg(clusterIPs []netip.Addr) string {
	ips := make([]string, 0, len(clusterIPs))
	for _, a := range clusterIPs {
		ips = append(ips, a.Unmap().String())
	}
	sort.Strings(ips)
	return strings.Join(ips, ",")
}

// ClientFlag reads the value of the flag name from the arguments the webhook
// rendered into the client container of p. It reports false for a pod without that
// container or flag.
func ClientFlag(p *corev1.Pod, name string) (string, bool) {
	for _, c := range p.Spec.InitContainers {
		if c.Name != ContainerName {
			continue
		}
		prefix := "-" + name + "="
		for _, a := range c.Args {
			if v, ok := strings.CutPrefix(a, prefix); ok && v != "" {
				return v, true
			}
		}
	}
	return "", false
}

// ClientArgs are the arguments of the client container, subcommand first: the
// shared client flags, the cluster IPs of the gateway Service and what the pod
// annotations ask for.
func (c Config) ClientArgs(clusterIPs []netip.Addr, ann annot.Annotations) []string {
	args := append([]string{"client"}, c.Shared.ClientArgs.Args()...)
	args = append(args, "-"+config.GatewayIPsFlag+"="+GatewayIPsArg(clusterIPs))
	args = append(args, "-"+config.WireDigestFlag+"="+c.Shared.WireDigest())
	if ann.Families != nil {
		fams := make([]string, 0, len(ann.Families))
		for _, f := range ann.Families {
			fams = append(fams, f.String())
		}
		args = append(args, "-families="+strings.Join(fams, ","))
	}
	if ann.IPv4.IsValid() {
		args = append(args, "-static-ipv4="+ann.IPv4.String())
	}
	if ann.IPv6.IsValid() {
		args = append(args, "-static-ipv6="+ann.IPv6.String())
	}
	return args
}

// Container renders the client native sidecar.
func Container(c Config, clusterIPs []netip.Addr, ann annot.Annotations) corev1.Container {
	always := corev1.ContainerRestartPolicyAlways
	f := false
	root := int64(0)
	return corev1.Container{
		Name:          ContainerName,
		Image:         c.Shared.Image,
		Args:          c.ClientArgs(clusterIPs, ann),
		RestartPolicy: &always,
		StartupProbe: &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				Exec: &corev1.ExecAction{Command: []string{Binary, "client", config.ProbeArg}},
			},
			PeriodSeconds:    probePeriodSeconds,
			TimeoutSeconds:   1,
			SuccessThreshold: 1,
			FailureThreshold: probeFailureThreshold,
		},
		// The same check once the sidecar runs: a client that closed its tunnel
		// removes the ready file, so the pod turns unready and leaves the endpoints.
		ReadinessProbe: &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				Exec: &corev1.ExecAction{Command: []string{Binary, "client", config.ProbeArg}},
			},
			PeriodSeconds:    readinessPeriodSeconds,
			TimeoutSeconds:   1,
			SuccessThreshold: 1,
			FailureThreshold: 1,
		},
		SecurityContext: &corev1.SecurityContext{
			RunAsUser:                &root,
			RunAsNonRoot:             &f,
			ReadOnlyRootFilesystem:   boolPtr(true),
			AllowPrivilegeEscalation: &f,
			SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
				Add:  []corev1.Capability{"NET_ADMIN"},
			},
		},
	}
}

// DNSConfig renders the pod dnsConfig for a pod in namespace: the gateway tunnel
// addresses and the search path the kubelet would set.
func DNSConfig(c Config, namespace string) *corev1.PodDNSConfig {
	n := ndots
	return &corev1.PodDNSConfig{
		Nameservers: c.Nameservers(),
		Searches: []string{
			namespace + ".svc." + c.Shared.ClusterDomain,
			"svc." + c.Shared.ClusterDomain,
			c.Shared.ClusterDomain,
		},
		Options: []corev1.PodDNSConfigOption{{Name: "ndots", Value: &n}},
	}
}

// Apply returns a copy of pod with the injection applied. Patch is the form the
// webhook sends. Both reach the same pod.
func Apply(c Config, pod *corev1.Pod, namespace string, clusterIPs []netip.Addr) (*corev1.Pod, error) {
	ann, err := check(c, pod, namespace, clusterIPs)
	if err != nil {
		return nil, err
	}
	out := pod.DeepCopy()
	sidecar := Container(c, clusterIPs, ann)
	var rest []corev1.Container
	for _, ic := range out.Spec.InitContainers {
		if ic.Name != ContainerName {
			rest = append(rest, ic)
		}
	}
	out.Spec.InitContainers = append([]corev1.Container{sidecar}, rest...)
	out.Spec.DNSPolicy = corev1.DNSNone
	out.Spec.DNSConfig = DNSConfig(c, namespace)
	if out.Annotations == nil {
		out.Annotations = map[string]string{}
	}
	out.Annotations[annot.KeyAdmitted] = annot.Hash(out.Annotations)
	out.Annotations[annot.KeyInjected] = c.PodDigest(clusterIPs)
	return out, nil
}

// check validates the inputs and returns the parsed annotations of the pod.
func check(c Config, pod *corev1.Pod, namespace string, clusterIPs []netip.Addr) (annot.Annotations, error) {
	if err := c.Validate(); err != nil {
		return annot.Annotations{}, fmt.Errorf("inject config: %w", err)
	}
	if len(clusterIPs) == 0 {
		return annot.Annotations{}, errors.New("no gateway cluster IP")
	}
	if namespace == "" {
		return annot.Annotations{}, errors.New("pod namespace is empty")
	}
	if pod.Spec.HostNetwork {
		return annot.Annotations{}, errors.New("a pod with hostNetwork cannot be routed")
	}
	ann, err := annot.Parse(pod.Annotations, c.Addr)
	if err != nil {
		return annot.Annotations{}, fmt.Errorf("annotations: %w", err)
	}
	return ann, nil
}

func boolPtr(b bool) *bool { return &b }

// escapePointer escapes a JSON pointer segment (RFC 6901).
func escapePointer(s string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(s)
}
