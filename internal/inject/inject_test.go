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
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/config"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func testConfig(t *testing.T) Config {
	t.Helper()
	a, err := addr.New(
		netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fd00:172:16::/64"))
	if err != nil {
		t.Fatal(err)
	}
	return Config{
		Image:   "ghcr.io/ruakij/podexit:1.0.0",
		Version: "1.0.0",
		Client: config.ClientArgs{
			GatewayName:     "podexit-gateway.vpn.svc.cluster.local",
			DNSKubernetes:   config.List{"10.43.0.10", "fd43::a"},
			LocalCIDRs:      config.List{"10.0.0.0/8", "fd42::/55"},
			KeepaliveMisses: 2,
		},
		Addr: a,
	}
}

func TestDigest(t *testing.T) {
	c := testConfig(t)
	d := Digest(c)
	if len(d) != digestLength || d != Digest(c) {
		t.Fatalf("digest %q is not stable", d)
	}
	// The digest must not change by accident: a new value stales every sidecar.
	if want := "09265259d0893c78"; d != want {
		t.Errorf("Digest = %s, want %s", d, want)
	}
	// The image is not an input.
	other := c
	other.Image = "example.com/other:2"
	if Digest(other) != d {
		t.Error("image changes the digest")
	}
	changes := map[string]func(*Config){
		"version":    func(c *Config) { c.Version = "1.0.1" },
		"gateway":    func(c *Config) { c.Client.GatewayName = "other.vpn.svc.cluster.local" },
		"dns":        func(c *Config) { c.Client.DNSKubernetes = config.List{"10.43.0.11", "fd43::a"} },
		"cidrs":      func(c *Config) { c.Client.LocalCIDRs = config.List{"10.0.0.0/8"} },
		"keepalive":  func(c *Config) { c.Client.KeepaliveMisses = 3 },
		"cidr order": func(c *Config) { c.Client.LocalCIDRs = config.List{"fd42::/55", "10.0.0.0/8"} },
		"families": func(c *Config) {
			a, _ := addr.New(netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.Prefix{})
			c.Addr = a
		},
	}
	seen := map[string]string{d: "base"}
	for name, mod := range changes {
		cc := testConfig(t)
		mod(&cc)
		got := Digest(cc)
		if prev, dup := seen[got]; dup {
			t.Errorf("%s gives the digest of %s", name, prev)
		}
		seen[got] = name
	}
}

func TestDigestFieldBoundaries(t *testing.T) {
	a := testConfig(t)
	b := testConfig(t)
	a.Client.DNSKubernetes = config.List{"10.43.0.10", "fd43::a"}
	b.Client.DNSKubernetes = config.List{"10.43.0.10,fd43::a"}
	// Same rendered flag, so the same digest is right.
	if Digest(a) != Digest(b) {
		t.Error("equal rendered arguments give different digests")
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"version", func(c *Config) { c.Version = "" }, "version is empty"},
		{"gateway", func(c *Config) { c.Client.GatewayName = "" }, "gateway name is empty"},
		{"families", func(c *Config) { c.Addr = addr.Config{} }, "no tunnel family"},
		{"image", func(c *Config) { c.Image = "" }, "image is empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testConfig(t)
			tt.mod(&c)
			_, err := Patch(c, &corev1.Pod{}, "vpn")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
	if _, err := Patch(testConfig(t), &corev1.Pod{}, ""); err == nil {
		t.Error("empty namespace accepted")
	}
	if _, err := Patch(testConfig(t), &corev1.Pod{Spec: corev1.PodSpec{HostNetwork: true}}, "vpn"); err == nil {
		t.Error("hostNetwork accepted")
	}
}

func TestContainer(t *testing.T) {
	c := Container(testConfig(t))
	if c.Name != "podexit-client" || c.Image != "ghcr.io/ruakij/podexit:1.0.0" {
		t.Errorf("name and image: %q %q", c.Name, c.Image)
	}
	if c.RestartPolicy == nil || *c.RestartPolicy != corev1.ContainerRestartPolicyAlways {
		t.Error("not a native sidecar")
	}
	wantArgs := []string{
		"client",
		"-gateway=podexit-gateway.vpn.svc.cluster.local",
		"-dns-kubernetes=10.43.0.10,fd43::a",
		"-local-cidrs=10.0.0.0/8,fd42::/55",
		"-keepalive-misses=2",
	}
	if !reflect.DeepEqual(c.Args, wantArgs) {
		t.Errorf("args = %v", c.Args)
	}
	if c.StartupProbe == nil || c.StartupProbe.Exec == nil ||
		!reflect.DeepEqual(c.StartupProbe.Exec.Command, []string{"/podexit", "client", "-probe"}) {
		t.Errorf("startup probe: %+v", c.StartupProbe)
	}
	sc := c.SecurityContext
	if sc == nil || *sc.RunAsUser != 0 || *sc.RunAsNonRoot || !*sc.ReadOnlyRootFilesystem || *sc.AllowPrivilegeEscalation ||
		sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault ||
		!reflect.DeepEqual(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) ||
		!reflect.DeepEqual(sc.Capabilities.Add, []corev1.Capability{"NET_ADMIN"}) {
		t.Errorf("security context: %+v", sc)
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
			old := Container(testConfig(t))
			old.Image = "ghcr.io/ruakij/podexit:0.9.0"
			p.Spec.InitContainers = []corev1.Container{old, {Name: "migrate", Image: "example.com/migrate:1"}}
		})},
		{"empty-init-list", pod(func(p *corev1.Pod) { p.Spec.InitContainers = []corev1.Container{} })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testConfig(t)
			patch, err := Patch(c, tt.pod, "vpn")
			if err != nil {
				t.Fatal(err)
			}
			golden(t, filepath.Join("testdata", tt.name+".patch.json"), indent(t, patch))

			// The patched pod is the golden result and equals Apply.
			got := applyPatch(t, tt.pod, patch)
			golden(t, filepath.Join("testdata", tt.name+".pod.json"), marshalIndent(t, got))
			want, err := Apply(c, tt.pod, "vpn")
			if err != nil {
				t.Fatal(err)
			}
			if !equality.Semantic.DeepEqual(got, want) {
				t.Errorf("patch result differs from Apply:\npatched %s\napplied %s", marshalIndent(t, got), marshalIndent(t, want))
			}

			// Applying the render again changes nothing.
			again, err := Patch(c, got, "vpn")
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
	// The API server defaults fields and other webhooks may add mounts.
	sc := &p.Spec.InitContainers[0]
	sc.TerminationMessagePath = "/dev/termination-log"
	sc.TerminationMessagePolicy = corev1.TerminationMessageReadFile
	sc.ImagePullPolicy = corev1.PullIfNotPresent
	sc.VolumeMounts = append(sc.VolumeMounts, corev1.VolumeMount{Name: "kube-api-access", MountPath: "/var/run/secrets"})
	if got := mustPatch(t, c, p); string(got) != "[]" {
		t.Errorf("patch after defaulting = %s", got)
	}
	// A real change is still found.
	sc.Args = append(sc.Args, "-extra")
	if got := mustPatch(t, c, p); !strings.Contains(string(got), `"replace","path":"/spec/initContainers/0"`) {
		t.Errorf("changed sidecar not replaced: %s", got)
	}
}

func TestPatchReinvocationAfterOtherWebhook(t *testing.T) {
	c := testConfig(t)
	p := applyPatch(t, pod(nil), mustPatch(t, c, pod(nil)))
	// Another webhook prepends an init container.
	p.Spec.InitContainers = append([]corev1.Container{{Name: "istio-init", Image: "example.com/istio:1"}}, p.Spec.InitContainers...)
	p = applyPatch(t, p, mustPatch(t, c, p))
	if len(p.Spec.InitContainers) != 2 || p.Spec.InitContainers[0].Name != ContainerName || p.Spec.InitContainers[1].Name != "istio-init" {
		t.Errorf("init containers: %+v", names(p.Spec.InitContainers))
	}
}

func TestPatchForeignDigestOverwritten(t *testing.T) {
	c := testConfig(t)
	p := pod(func(p *corev1.Pod) { p.Annotations = map[string]string{annot.KeyInjected: "forged"} })
	got := applyPatch(t, p, mustPatch(t, c, p))
	if got.Annotations[annot.KeyInjected] != Digest(c) {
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
	applied, err := Apply(c, p, "vpn")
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
	b, err := Patch(c, p, "vpn")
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
