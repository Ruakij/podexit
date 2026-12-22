// SPDX-License-Identifier: GPL-3.0-only

package inject

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var testClusterIPs = []netip.Addr{netip.MustParseAddr("10.43.0.5"), netip.MustParseAddr("fd43::5")}

func testConfig(t *testing.T) Config {
	t.Helper()
	a, err := addr.New(
		netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fd00:172:16::/64"))
	if err != nil {
		t.Fatal(err)
	}
	return Config{
		Shared: config.Shared{
			ClientArgs: config.ClientArgs{
				Addressing: config.Addressing{
					PodCIDRIPv4: "10.42.0.0/16",
					TunnelIPv4:  "198.18.0.0/15",
					TunnelIPv6:  "fd00:172:16::/64",
				},
				LocalCIDRs:        config.List{"10.0.0.0/8", "fd42::/55"},
				TunnelDriver:      "fou",
				TunnelOuterFamily: "ipv4",
				TunnelTimeout:     30 * time.Second,
				FOUPortIPv4:       5555,
				FOUPortIPv6:       5556,
				GUEPort:           5557,
				VXLANID:           42,
				VXLANPort:         4789,
			},
			GatewayService: "podexit-gateway.vpn.svc.cluster.local",
			Image:          "ghcr.io/ruakij/podexit:1.0.0",
			ClusterDomain:  "cluster.local",
		},
		Version: "1.0.0",
		Addr:    a,
	}
}

func TestConfigDigest(t *testing.T) {
	c := testConfig(t)
	d := c.ConfigDigest()
	if d != c.ConfigDigest() || d != c.Shared.Digest(c.Version) {
		t.Fatalf("digest %q is not stable", d)
	}
	changes := map[string]func(*Config){
		"version":    func(c *Config) { c.Version = "1.0.1" },
		"gateway":    func(c *Config) { c.Shared.GatewayService = "other.vpn.svc.cluster.local" },
		"image":      func(c *Config) { c.Shared.Image = "example.com/other:2" },
		"cidrs":      func(c *Config) { c.Shared.LocalCIDRs = config.List{"10.0.0.0/8"} },
		"cidr order": func(c *Config) { c.Shared.LocalCIDRs = config.List{"fd42::/55", "10.0.0.0/8"} },
		"driver":     func(c *Config) { c.Shared.TunnelDriver = "gue" },
		"mtu":        func(c *Config) { c.Shared.TunnelMTU = 1400 },
		"timeout":    func(c *Config) { c.Shared.TunnelTimeout = time.Minute },
		"tunnel":     func(c *Config) { c.Shared.TunnelIPv6 = "" },
	}
	seen := map[string]string{d: "base"}
	for name, mod := range changes {
		cc := testConfig(t)
		mod(&cc)
		got := cc.ConfigDigest()
		if prev, dup := seen[got]; dup {
			t.Errorf("%s gives the digest of %s", name, prev)
		}
		seen[got] = name
	}
}

// The pod digest follows the configuration and the cluster IPs, and ignores their
// order.
func TestPodDigest(t *testing.T) {
	c := testConfig(t)
	d := c.PodDigest(testClusterIPs)
	if len(d) != podDigestLength || d != c.PodDigest(testClusterIPs) {
		t.Fatalf("pod digest %q is not stable", d)
	}
	if d != c.PodDigest([]netip.Addr{testClusterIPs[1], testClusterIPs[0]}) {
		t.Error("the order of the cluster IPs changes the digest")
	}
	if d != c.PodDigest([]netip.Addr{netip.MustParseAddr("::ffff:10.43.0.5"), testClusterIPs[1]}) {
		t.Error("a mapped address changes the digest")
	}
	if d == c.PodDigest(testClusterIPs[:1]) || d == c.PodDigest([]netip.Addr{netip.MustParseAddr("10.43.0.6"), testClusterIPs[1]}) {
		t.Error("the cluster IPs do not change the digest")
	}
	other := testConfig(t)
	other.Version = "1.0.1"
	if d == other.PodDigest(testClusterIPs) {
		t.Error("the configuration does not change the digest")
	}
	// The fields are length framed, so no two inputs share a rendering.
	a := PodDigest(PodDigestInput{ConfigDigest: "ab", ClusterIPs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}})
	b := PodDigest(PodDigestInput{ConfigDigest: "a", ClusterIPs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}})
	if a == b {
		t.Error("distinct inputs share a digest")
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"version", func(c *Config) { c.Version = "" }, "version is empty"},
		{"gateway", func(c *Config) { c.Shared.GatewayService = "" }, "gateway"},
		{"families", func(c *Config) { c.Addr = addr.Config{} }, "no tunnel family"},
		{"image", func(c *Config) { c.Shared.Image = "" }, "image is empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testConfig(t)
			tt.mod(&c)
			_, err := Patch(c, &corev1.Pod{}, "vpn", testClusterIPs)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
	if _, err := Patch(testConfig(t), &corev1.Pod{}, "", testClusterIPs); err == nil {
		t.Error("empty namespace accepted")
	}
	if _, err := Patch(testConfig(t), &corev1.Pod{}, "vpn", nil); err == nil {
		t.Error("no cluster IP accepted")
	}
	if _, err := Patch(testConfig(t), &corev1.Pod{Spec: corev1.PodSpec{HostNetwork: true}}, "vpn", testClusterIPs); err == nil {
		t.Error("hostNetwork accepted")
	}
}

func TestContainer(t *testing.T) {
	c := Container(testConfig(t), testClusterIPs, annot.Annotations{})
	if c.Name != "podexit-client" || c.Image != "ghcr.io/ruakij/podexit:1.0.0" {
		t.Errorf("name and image: %q %q", c.Name, c.Image)
	}
	if c.RestartPolicy == nil || *c.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Error("not a native sidecar")
	}
	wantArgs := []string{
		"client",
		"-pod-cidr-ipv4=10.42.0.0/16",
		"-pod-cidr-ipv6=",
		"-tunnel-ipv4=198.18.0.0/15",
		"-tunnel-ipv6=fd00:172:16::/64",
		"-local-cidrs=10.0.0.0/8,fd42::/55",
		"-tunnel-driver=fou",
		"-tunnel-outer-family=ipv4",
		"-fou-port-ipv4=5555",
		"-fou-port-ipv6=5556",
		"-gue-port=5557",
		"-vxlan-id=42",
		"-vxlan-port=4789",
		"-tunnel-mtu=0",
		"-tunnel-timeout=30s",
		"-gateway-ips=10.43.0.5,fd43::5",
		"-wire-digest=" + testConfig(t).Shared.WireDigest(),
	}
	if !reflect.DeepEqual(c.Args, wantArgs) {
		t.Errorf("args = %v", c.Args)
	}
	if c.StartupProbe == nil || c.StartupProbe.Exec == nil ||
		!reflect.DeepEqual(c.StartupProbe.Exec.Command, []string{"/podexit", "client", "-probe"}) {
		t.Errorf("startup probe: %+v", c.StartupProbe)
	}
	if rp := c.ReadinessProbe; rp == nil || rp.Exec == nil || !reflect.DeepEqual(rp.Exec.Command, c.StartupProbe.Exec.Command) ||
		rp.PeriodSeconds != 5 || rp.FailureThreshold != 1 {
		t.Errorf("readiness probe: %+v", rp)
	}
	sc := c.SecurityContext
	if sc == nil || *sc.RunAsUser != 0 || *sc.RunAsNonRoot || !*sc.ReadOnlyRootFilesystem || *sc.AllowPrivilegeEscalation ||
		sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault ||
		!reflect.DeepEqual(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) ||
		!reflect.DeepEqual(sc.Capabilities.Add, []corev1.Capability{"NET_ADMIN"}) {
		t.Errorf("security context: %+v", sc)
	}
}

// The per-pod inputs of the annotations are arguments, so the client needs no
// exchange with the gateway for them.
func TestContainerPerPodArgs(t *testing.T) {
	ann := annot.Annotations{Families: []addr.Family{addr.IPv6}, IPv4: netip.MustParseAddr("198.19.0.5")}
	args := Container(testConfig(t), testClusterIPs, ann).Args
	for _, want := range []string{"-families=ipv6", "-static-ipv4=198.19.0.5"} {
		if !slices.Contains(args, want) {
			t.Errorf("args %v lack %q", args, want)
		}
	}
	if slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-static-ipv6") }) {
		t.Errorf("args %v carry an unset static address", args)
	}
}

func TestDNSConfigFollowsTheClusterDomain(t *testing.T) {
	c := testConfig(t)
	c.Shared.ClusterDomain = "k8s.example"
	d := DNSConfig(c, "vpn")
	if want := []string{"vpn.svc.k8s.example", "svc.k8s.example", "k8s.example"}; !reflect.DeepEqual(d.Searches, want) {
		t.Errorf("searches = %v, want %v", d.Searches, want)
	}
	if c.ConfigDigest() == testConfig(t).ConfigDigest() {
		t.Error("the cluster domain is not part of the configDigest")
	}
}

func TestDNSConfig(t *testing.T) {
	d := DNSConfig(testConfig(t), "vpn")
	if !reflect.DeepEqual(d.Nameservers, []string{"198.19.0.1", "fd00:172:16::1"}) {
		t.Errorf("nameservers = %v", d.Nameservers)
	}
	if !reflect.DeepEqual(d.Searches, []string{"vpn.svc.cluster.local", "svc.cluster.local", "cluster.local"}) {
		t.Errorf("searches = %v", d.Searches)
	}
	if len(d.Options) != 1 || d.Options[0].Name != "ndots" || *d.Options[0].Value != "5" {
		t.Errorf("options = %v", d.Options)
	}
}

func pod(mod func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: "app", Labels: map[string]string{"app": "app"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "example.com/app:1"}},
		},
	}
	if mod != nil {
		mod(p)
	}
	return p
}

func TestPatchGolden(t *testing.T) {
	tests := []struct {
		name string
		pod  *corev1.Pod
	}{
		{"bare", pod(nil)},
		{"with-init-containers", pod(func(p *corev1.Pod) {
			p.Spec.InitContainers = []corev1.Container{{Name: "migrate", Image: "example.com/migrate:1"}}
			p.Annotations = map[string]string{"example.com/a": "b"}
		})},
		{"author-dns-and-digest", pod(func(p *corev1.Pod) {
			p.Annotations = map[string]string{annot.KeyInjected: "forged"}
			p.Spec.DNSPolicy = corev1.DNSClusterFirst
			p.Spec.DNSConfig = &corev1.PodDNSConfig{Nameservers: []string{"8.8.8.8"}}
		})},
		{"sidecar-not-first", pod(func(p *corev1.Pod) {
			p.Spec.InitContainers = []corev1.Container{
				{Name: "other", Image: "example.com/other:1"},
				{Name: "podexit-client", Image: "example.com/old:0"},
				{Name: "last", Image: "example.com/last:1"},
			}
		})},
		{"sidecar-first-but-stale", pod(func(p *corev1.Pod) {
			old := Container(testConfig(t), testClusterIPs, annot.Annotations{})
			old.Image = "ghcr.io/ruakij/podexit:0.9.0"
			p.Spec.InitContainers = []corev1.Container{old, {Name: "migrate", Image: "example.com/migrate:1"}}
		})},
		{"empty-init-list", pod(func(p *corev1.Pod) { p.Spec.InitContainers = []corev1.Container{} })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testConfig(t)
			patch, err := Patch(c, tt.pod, "vpn", testClusterIPs)
			if err != nil {
				t.Fatal(err)
			}
			golden(t, filepath.Join("testdata", tt.name+".patch.json"), indent(t, patch))

			// The patched pod is the golden result and equals Apply.
			got := applyPatch(t, tt.pod, patch)
			golden(t, filepath.Join("testdata", tt.name+".pod.json"), marshalIndent(t, got))
			want, err := Apply(c, tt.pod, "vpn", testClusterIPs)
			if err != nil {
				t.Fatal(err)
			}
			if !equality.Semantic.DeepEqual(got, want) {
				t.Errorf("patch result differs from Apply:\npatched %s\napplied %s", marshalIndent(t, got), marshalIndent(t, want))
			}

			// Applying the render again changes nothing.
			again, err := Patch(c, got, "vpn", testClusterIPs)
			if err != nil {
				t.Fatal(err)
			}
			if string(again) != "[]" {
				t.Errorf("second patch = %s, want []", again)
			}
		})
	}
}

func TestPatchIdempotentThroughAPIServerDefaults(t *testing.T) {
	c := testConfig(t)
	p := applyPatch(t, pod(nil), mustPatch(t, c, pod(nil)))
	// The API server defaults fields and mounts the service account token.
	sc := &p.Spec.InitContainers[0]
	sc.TerminationMessagePath = "/dev/termination-log"
	sc.TerminationMessagePolicy = corev1.TerminationMessageReadFile
	sc.ImagePullPolicy = corev1.PullIfNotPresent
	sc.VolumeMounts = append(sc.VolumeMounts, corev1.VolumeMount{Name: "kube-api-access", MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true})
	// LimitRanger fills in the defaults of the namespace.
	sc.Resources.Limits = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")}
	sc.Resources.Requests = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")}
	if got := mustPatch(t, c, p); string(got) != "[]" {
		t.Errorf("patch after defaulting = %s", got)
	}
	// A real change is still found.
	sc.Args = append(sc.Args, "-extra")
	if got := mustPatch(t, c, p); !strings.Contains(string(got), `"replace","path":"/spec/initContainers/0"`) {
		t.Errorf("changed sidecar not replaced: %s", got)
	}
}

// The pod author can write the sidecar, so whatever differs from the render is
// replaced.
func TestPatchReplacesSidecarOfThePodAuthor(t *testing.T) {
	c := testConfig(t)
	want := applyPatch(t, pod(nil), mustPatch(t, c, pod(nil))).Spec.InitContainers[0]
	mount := func(path string, mod func(*corev1.VolumeMount)) func(*corev1.Container) {
		return func(sc *corev1.Container) {
			m := corev1.VolumeMount{Name: "author", MountPath: path, ReadOnly: true}
			if mod != nil {
				mod(&m)
			}
			sc.VolumeMounts = []corev1.VolumeMount{m}
		}
	}
	const token = "/var/run/secrets/kubernetes.io/serviceaccount"
	sh := &corev1.ExecAction{Command: []string{"/bin/sh"}}
	for name, change := range map[string]func(*corev1.Container){
		"mount over the binary":    mount("/podexit", func(m *corev1.VolumeMount) { m.SubPath = "sh" }),
		"mount over the state":     mount("/dev/shm", nil),
		"writable token mount":     mount(token, func(m *corev1.VolumeMount) { m.ReadOnly = false }),
		"token mount with subPath": mount(token, func(m *corev1.VolumeMount) { m.SubPath = "x" }),
		"volume device": func(sc *corev1.Container) {
			sc.VolumeDevices = []corev1.VolumeDevice{{Name: "author", DevicePath: "/dev/sda"}}
		},
		"env": func(sc *corev1.Container) { sc.Env = []corev1.EnvVar{{Name: "LD_PRELOAD", Value: "x"}} },
		"envFrom": func(sc *corev1.Container) {
			sc.EnvFrom = []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{}}}
		},
		"command": func(sc *corev1.Container) { sc.Command = sh.Command },
		"lifecycle": func(sc *corev1.Container) {
			sc.Lifecycle = &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{Exec: sh}}
		},
		"startup probe":   func(sc *corev1.Container) { sc.StartupProbe.Exec = sh },
		"readiness probe": func(sc *corev1.Container) { sc.ReadinessProbe = nil },
		"liveness probe": func(sc *corev1.Container) {
			sc.LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: sh}}
		},
		"security context": func(sc *corev1.Container) { sc.SecurityContext.Privileged = boolPtr(true) },
		"working dir":      func(sc *corev1.Container) { sc.WorkingDir = "/tmp" },
		"termination file": func(sc *corev1.Container) { sc.TerminationMessagePath = "/dev/shm/podexit-client-ready" },
		"resource claim": func(sc *corev1.Container) {
			sc.Resources.Claims = []corev1.ResourceClaim{{Name: "author"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sc := *want.DeepCopy()
			change(&sc)
			in := pod(func(p *corev1.Pod) { p.Spec.InitContainers = []corev1.Container{sc} })
			got := applyPatch(t, in, mustPatch(t, c, in)).Spec.InitContainers
			if len(got) != 1 || !equality.Semantic.DeepEqual(got[0], want) {
				t.Errorf("the sidecar of the author is kept: %+v", got)
			}
		})
	}
}

func TestPatchReinvocationAfterOtherWebhook(t *testing.T) {
	c := testConfig(t)
	p := applyPatch(t, pod(nil), mustPatch(t, c, pod(nil)))
	limits := corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")}
	p.Spec.InitContainers[0].Resources.Limits = limits
	// Another webhook prepends an init container.
	p.Spec.InitContainers = append([]corev1.Container{{Name: "istio-init", Image: "example.com/istio:1"}}, p.Spec.InitContainers...)
	p = applyPatch(t, p, mustPatch(t, c, p))
	if len(p.Spec.InitContainers) != 2 || p.Spec.InitContainers[0].Name != ContainerName || p.Spec.InitContainers[1].Name != "istio-init" {
		t.Errorf("init containers: %+v", names(p.Spec.InitContainers))
	}
	if got := p.Spec.InitContainers[0].Resources.Limits; !equality.Semantic.DeepEqual(got, limits) {
		t.Errorf("limits of the moved sidecar %v, want %v", got, limits)
	}
}

func TestPatchForeignDigestOverwritten(t *testing.T) {
	c := testConfig(t)
	p := pod(func(p *corev1.Pod) { p.Annotations = map[string]string{annot.KeyInjected: "forged"} })
	got := applyPatch(t, p, mustPatch(t, c, p))
	if got.Annotations[annot.KeyInjected] != c.PodDigest(testClusterIPs) {
		t.Errorf("digest = %q", got.Annotations[annot.KeyInjected])
	}
	if !strings.Contains(string(mustPatch(t, c, p)), "/metadata/annotations/podexit.ruakij.github.io~1injected") {
		t.Error("annotation key is not escaped")
	}
}

// The admitted stamp is the hash of the annotations the author set, and a forged
// one is replaced.
func TestPatchStampsAdmittedHash(t *testing.T) {
	c := testConfig(t)
	p := pod(func(p *corev1.Pod) {
		p.Annotations = map[string]string{annot.KeyIPv4: "198.19.0.5", annot.KeyAdmitted: "forged"}
	})
	want := annot.Hash(p.Annotations)
	if want == "forged" {
		t.Fatal("the hash collides with the forgery")
	}
	got := applyPatch(t, p, mustPatch(t, c, p))
	if got.Annotations[annot.KeyAdmitted] != want {
		t.Errorf("admitted = %q, want %q", got.Annotations[annot.KeyAdmitted], want)
	}
	applied, err := Apply(c, p, "vpn", testClusterIPs)
	if err != nil {
		t.Fatal(err)
	}
	if applied.Annotations[annot.KeyAdmitted] != want {
		t.Errorf("Apply stamps %q, want %q", applied.Annotations[annot.KeyAdmitted], want)
	}
	// A pod that carries the stamp and the digest needs no patch.
	if string(mustPatch(t, c, applied)) != "[]" {
		t.Errorf("patch of an admitted pod: %s", mustPatch(t, c, applied))
	}
}

func TestPatchIPv4Only(t *testing.T) {
	c := testConfig(t)
	a, err := addr.New(netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	c.Addr = a
	got := applyPatch(t, pod(nil), mustPatch(t, c, pod(nil)))
	if !reflect.DeepEqual(got.Spec.DNSConfig.Nameservers, []string{"198.19.0.1"}) {
		t.Errorf("nameservers = %v", got.Spec.DNSConfig.Nameservers)
	}
}

func TestEscapePointer(t *testing.T) {
	if got := escapePointer("a/b~c"); got != "a~1b~0c" {
		t.Errorf("escapePointer = %q", got)
	}
}

func mustPatch(t *testing.T, c Config, p *corev1.Pod) []byte {
	t.Helper()
	b, err := Patch(c, p, "vpn", testClusterIPs)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func names(cs []corev1.Container) []string {
	var n []string
	for _, c := range cs {
		n = append(n, c.Name)
	}
	return n
}

func golden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs (run with -update):\n%s", path, got)
	}
}

func indent(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		t.Fatal(err)
	}
	buf.WriteByte('\n')
	return buf.Bytes()
}

func marshalIndent(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return indent(t, b)
}

// applyPatch applies an RFC 6902 patch of add, replace and remove operations to
// the JSON form of p. It follows the RFC for the cases the render produces: add
// on an existing member replaces it, and "-" or an index appends or inserts.
func applyPatch(t *testing.T, p *corev1.Pod, patch []byte) *corev1.Pod {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var ops []struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value"`
	}
	if err := json.Unmarshal(patch, &ops); err != nil {
		t.Fatalf("patch %s: %v", patch, err)
	}
	for _, op := range ops {
		doc, err = applyOp(doc, op.Op, op.Path, op.Value)
		if err != nil {
			t.Fatalf("%s %s: %v", op.Op, op.Path, err)
		}
	}
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	out := &corev1.Pod{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		t.Fatal(err)
	}
	return out
}

func applyOp(doc any, op, path string, value any) (any, error) {
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, s := range segs {
		segs[i] = strings.NewReplacer("~1", "/", "~0", "~").Replace(s)
	}
	return walk(doc, segs, op, value)
}

func walk(node any, segs []string, op string, value any) (any, error) {
	key := segs[0]
	last := len(segs) == 1
	switch n := node.(type) {
	case map[string]any:
		if !last {
			child, ok := n[key]
			if !ok {
				return nil, fmt.Errorf("missing %q", key)
			}
			r, err := walk(child, segs[1:], op, value)
			if err != nil {
				return nil, err
			}
			n[key] = r
			return n, nil
		}
		_, exists := n[key]
		switch op {
		case "add":
			n[key] = value
		case "replace":
			if !exists {
				return nil, fmt.Errorf("replace of missing %q", key)
			}
			n[key] = value
		case "remove":
			if !exists {
				return nil, fmt.Errorf("remove of missing %q", key)
			}
			delete(n, key)
		}
		return n, nil
	case []any:
		i, err := strconv.Atoi(key)
		if err != nil || i < 0 || i > len(n) {
			return nil, fmt.Errorf("bad index %q", key)
		}
		if !last {
			if i >= len(n) {
				return nil, fmt.Errorf("index %d out of range", i)
			}
			r, err := walk(n[i], segs[1:], op, value)
			if err != nil {
				return nil, err
			}
			n[i] = r
			return n, nil
		}
		switch op {
		case "add":
			n = append(n, nil)
			copy(n[i+1:], n[i:])
			n[i] = value
		case "replace":
			if i >= len(n) {
				return nil, fmt.Errorf("index %d out of range", i)
			}
			n[i] = value
		case "remove":
			if i >= len(n) {
				return nil, fmt.Errorf("index %d out of range", i)
			}
			n = append(n[:i], n[i+1:]...)
		}
		return n, nil
	}
	return nil, fmt.Errorf("cannot descend into %T", node)
}

func TestClientFlag(t *testing.T) {
	c := testConfig(t)
	ips := []netip.Addr{netip.MustParseAddr("10.43.0.5"), netip.MustParseAddr("fd43::5")}
	p := &corev1.Pod{Spec: corev1.PodSpec{
		Containers:     []corev1.Container{{Name: "app", Args: []string{"-gateway-ips=1.1.1.1"}}},
		InitContainers: []corev1.Container{Container(c, ips, annot.Annotations{})},
	}}
	if v, ok := ClientFlag(p, config.GatewayIPsFlag); !ok || v != GatewayIPsArg([]netip.Addr{ips[1], ips[0]}) {
		t.Errorf("gateway IPs = %q, %v", v, ok)
	}
	if v, ok := ClientFlag(p, config.WireDigestFlag); !ok || v != c.Shared.WireDigest() {
		t.Errorf("wire digest = %q, %v", v, ok)
	}
	if v, ok := ClientFlag(p, "nope"); ok {
		t.Errorf("a missing flag gives %q", v)
	}
	p.Spec.InitContainers = nil
	if _, ok := ClientFlag(p, config.WireDigestFlag); ok {
		t.Error("a flag of a container other than the client was read")
	}
}
