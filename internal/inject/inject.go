// SPDX-License-Identifier: GPL-3.0-only

// Package inject renders what the webhook adds to a routed pod: the client native
// sidecar, the dnsConfig, the dnsPolicy and the digest annotation. It does no I/O.
// The gateway calls Digest with the same configuration to find pods with a stale
// sidecar.
package inject

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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

	digestLength = 16
)

// Config is everything the render depends on.
type Config struct {
	// Image is the client image, only needed to render the sidecar.
	Image string
	// Version is the podexit version of the client. It is part of the digest, so a
	// new release makes every sidecar stale.
	Version string
	// Client holds the client arguments.
	Client config.ClientArgs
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
	if c.Client.GatewayName == "" {
		errs = append(errs, errors.New("gateway name is empty"))
	}
	return errors.Join(errs...)
}

// Nameservers are the fixed gateway tunnel addresses of the active families, IPv4
// first.
func (c Config) Nameservers() []string {
	var ns []string
	for _, f := range c.Addr.Active() {
		ns = append(ns, c.Addr.Gateway(f).String())
	}
	return ns
}

// ClientArgs are the arguments of the client container, subcommand first.
func (c Config) ClientArgs() []string {
	return append([]string{"client"}, c.Client.Args()...)
}

// Digest identifies the render: the client version, the client arguments and the
// nameservers. The webhook stamps it on the pod and the gateway compares it. The
// image is not part of it, as the gateway does not know it and the version
// identifies the release.
func Digest(c Config) string {
	h := sha256.New()
	write := func(kind string, values []string) {
		fmt.Fprintf(h, "%s=%d\n", kind, len(values))
		for _, v := range values {
			fmt.Fprintf(h, "%d:%s\n", len(v), v)
		}
	}
	write("version", []string{c.Version})
	write("args", c.ClientArgs())
	write("dns", c.Nameservers())
	return hex.EncodeToString(h.Sum(nil))[:digestLength]
}

// Container renders the client native sidecar.
func Container(c Config) corev1.Container {
	always := corev1.ContainerRestartPolicyAlways
	f := false
	root := int64(0)
	return corev1.Container{
		Name:          ContainerName,
		Image:         c.Image,
		Args:          c.ClientArgs(),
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
			namespace + ".svc.cluster.local",
			"svc.cluster.local",
			"cluster.local",
		},
		Options: []corev1.PodDNSConfigOption{{Name: "ndots", Value: &n}},
	}
}

// Apply returns a copy of pod with the injection applied. Patch is the form the
// webhook sends. Both reach the same pod.
func Apply(c Config, pod *corev1.Pod, namespace string) (*corev1.Pod, error) {
	if err := check(c, pod, namespace); err != nil {
		return nil, err
	}
	out := pod.DeepCopy()
	sidecar := Container(c)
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
	out.Annotations[annot.KeyInjected] = Digest(c)
	return out, nil
}

func check(c Config, pod *corev1.Pod, namespace string) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("inject config: %w", err)
	}
	if c.Image == "" {
		return errors.New("inject config: image is empty")
	}
	if namespace == "" {
		return errors.New("pod namespace is empty")
	}
	if pod.Spec.HostNetwork {
		return errors.New("a pod with hostNetwork cannot be routed")
	}
	return nil
}

func boolPtr(b bool) *bool { return &b }

// escapePointer escapes a JSON pointer segment (RFC 6901).
func escapePointer(s string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(s)
}
