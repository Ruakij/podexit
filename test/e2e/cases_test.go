//go:build e2e

// SPDX-License-Identifier: GPL-3.0-only

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const annInjected = `podexit\.ruakij\.github\.io/injected`

func kubectl(args ...string) (string, error) {
	return run("kubectl", append([]string{"--context", kubeCtx}, args...)...)
}

func mustKubectl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := kubectl(args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// create applies a manifest with kubectl create, which adds no last-applied annotation.
func create(manifest string) (string, error) {
	var stderr strings.Builder
	cmd := exec.Command("kubectl", "--context", kubeCtx, "create", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("kubectl create: %w: %s", err, stderr.String())
	}
	return string(out), nil
}

// podYAML renders a pod that runs the tools image.
func podYAML(ns, name string, hostNetwork bool) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
  labels: {e2e: client}
spec:
  nodeName: %s
  hostNetwork: %t
  terminationGracePeriodSeconds: 0
  containers:
    - name: app
      image: %s:e2e
      imagePullPolicy: Never
      command: [sleep, infinity]
`, name, ns, appNode, hostNetwork, toolsImg)
}

// readyTimedOut is set once a routed pod did not become Ready in time. The routed pods
// that follow would fail the same way and each would wait the full time, so they fail
// at once.
var readyTimedOut atomic.Bool

// startPod creates a pod and removes it at the end of the test.
func startPod(t *testing.T, ns, name string) {
	t.Helper()
	startPodYAML(t, ns, name, podYAML(ns, name, false))
}

// startPodYAML creates the pod of the manifest and removes it at the end of the test.
func startPodYAML(t *testing.T, ns, name, manifest string) {
	t.Helper()
	if ns == routedNS && readyTimedOut.Load() {
		t.Fatal("an earlier routed pod did not become Ready, so this test does not wait for another one")
	}
	// A run that was killed can leave its pod behind.
	_, _ = kubectl("-n", ns, "delete", "pod", name, "--now", "--ignore-not-found")
	// The controller pods can still be settling after a chart upgrade.
	pollUntil(t, time.Minute, "the pod to be admitted", func() error {
		_, err := create(manifest)
		if err != nil && !strings.Contains(err.Error(), "failed calling webhook") {
			t.Fatal(err)
		}
		return err
	})
	t.Cleanup(func() {
		_, _ = kubectl("-n", ns, "delete", "pod", name, "--now", "--wait=false")
	})
	diagnoseOnFailure(t, ns, name)
	if _, err := kubectl("-n", ns, "wait", "--for=condition=Ready", "pod/"+name, "--timeout=180s"); err != nil {
		if ns == routedNS && strings.Contains(err.Error(), "timed out") {
			readyTimedOut.Store(true)
		}
		t.Fatal(err)
	}
}

func exe(ns, name, cmd string) (string, error) {
	return kubectl("-n", ns, "exec", name, "-c", "app", "--", "sh", "-c", cmd)
}

func echoCmd() string {
	return fmt.Sprintf("curl -s -m 5 http://%s:8080/cgi-bin/ip", echoIP)
}

// seenBy returns the source address the echo server sees for a request of the pod.
// The server listens dual stack and prints an IPv4 peer as [::ffff:a.b.c.d].
func seenBy(ns, name string) (string, error) {
	out, err := exe(ns, name, echoCmd())
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimPrefix(out, "[::ffff:"), "]"), nil
}

func nodeIP(t *testing.T, node string) string {
	t.Helper()
	return mustKubectl(t, "get", "node", node, "-o", `jsonpath={.status.addresses[?(@.type=="InternalIP")].address}`)
}

func gatewayPod(t *testing.T, field string) string {
	t.Helper()
	return mustKubectl(t, "-n", releaseNS, "get", "pod", "-l",
		"app.kubernetes.io/component=gateway,app.kubernetes.io/instance=podexit",
		"-o", "jsonpath={.items[0].status."+field+"}")
}

// A routed pod gets the sidecar and reaches the echo server with the gateway as source.
// The pod runs on another node than the gateway, and Cilium masquerades the gateway
// egress to its node address.
func TestRoutedPodExitsThroughGateway(t *testing.T) {
	startPod(t, routedNS, "exit")

	init := mustKubectl(t, "-n", routedNS, "get", "pod", "exit", "-o", "jsonpath={.spec.initContainers[*].name}")
	if !strings.Contains(init, "podexit-client") {
		t.Fatalf("init containers %q have no podexit-client", init)
	}
	if got := mustKubectl(t, "-n", routedNS, "get", "pod", "exit", "-o", "jsonpath={.metadata.annotations."+annInjected+"}"); got == "" {
		t.Fatal("pod has no injected annotation")
	}

	gwHost, gwPod, appHost := gatewayPod(t, "hostIP"), gatewayPod(t, "podIP"), nodeIP(t, appNode)
	if gwHost == appHost {
		t.Fatalf("gateway and routed pod share the node %s", gwHost)
	}
	var got string
	pollUntil(t, time.Minute, "the echo server to see the gateway", func() error {
		out, err := seenBy(routedNS, "exit")
		if err != nil {
			return err
		}
		got = out
		if got != gwHost && got != gwPod {
			return fmt.Errorf("echo saw %q, want the gateway %s or its node %s", got, gwPod, gwHost)
		}
		return nil
	})
	t.Logf("echo saw %s, gateway pod %s on node %s, routed pod node %s", got, gwPod, gwHost, appHost)
}

// An unrouted namespace is untouched and exits through its own node.
func TestUnroutedPodUntouched(t *testing.T) {
	startPod(t, worldNS, "plain")

	init := mustKubectl(t, "-n", worldNS, "get", "pod", "plain", "-o", "jsonpath={.spec.initContainers[*].name}")
	if init != "" {
		t.Fatalf("unrouted pod has init containers %q", init)
	}
	if got := mustKubectl(t, "-n", worldNS, "get", "pod", "plain", "-o", "jsonpath={.metadata.annotations}"); strings.Contains(got, "podexit") {
		t.Fatalf("unrouted pod has annotations %s", got)
	}
	got, err := seenBy(worldNS, "plain")
	if err != nil {
		t.Fatal(err)
	}
	if want := nodeIP(t, appNode); got != want {
		t.Fatalf("echo saw %q, want its own node %s", got, want)
	}
}

func TestHostNetworkPodDenied(t *testing.T) {
	_, err := create(podYAML(routedNS, "host", true))
	if err == nil {
		_, _ = kubectl("-n", routedNS, "delete", "pod", "host", "--now", "--wait=false")
		t.Fatal("a hostNetwork pod was admitted to a routed namespace")
	}
	t.Logf("denied: %v", err)
}

// The admission policy keeps the podexit annotations of a running pod fixed.
func TestAnnotationsImmutable(t *testing.T) {
	startPod(t, routedNS, "ann")

	if _, err := kubectl("-n", routedNS, "annotate", "pod", "ann", "--overwrite", "podexit.ruakij.github.io/peers=all"); err == nil {
		t.Fatal("a podexit annotation was added to a running pod")
	}
	if _, err := kubectl("-n", routedNS, "annotate", "pod", "ann", "--overwrite", "podexit.ruakij.github.io/injected=forged"); err == nil {
		t.Fatal("the injected annotation was changed on a running pod")
	}
	mustKubectl(t, "-n", routedNS, "annotate", "pod", "ann", "--overwrite", "example.com/other=ok")
}

// Without the MutatingWebhookConfiguration a plain pod reaches the API server. The
// require-sidecar policy denies it, so the pod never starts unrouted. The configuration
// comes back at the end, and the next test finds the webhook working.
func TestPlainPodDeniedWithoutWebhook(t *testing.T) {
	name := mustKubectl(t, "get", "mutatingwebhookconfiguration", "-l", "app.kubernetes.io/instance=podexit", "-o", "name")
	saved := mustKubectl(t, "get", name, "-o", "json")
	var cfg map[string]any
	if err := json.Unmarshal([]byte(saved), &cfg); err != nil {
		t.Fatal(err)
	}
	meta := cfg["metadata"].(map[string]any)
	for _, k := range []string{"resourceVersion", "uid", "creationTimestamp", "generation", "managedFields"} {
		delete(meta, k)
	}
	manifest, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_, _ = kubectl("-n", routedNS, "delete", "pod", "nohook", "--now", "--ignore-not-found")
		if _, err := kubectl("get", name); err != nil {
			if _, err := create(string(manifest)); err != nil {
				t.Errorf("restoring the webhook configuration: %v", err)
				return
			}
		}
		// The API server takes a moment to use the restored webhook. A pod created before
		// then is denied by the policy.
		pollUntil(t, time.Minute, "the restored webhook to inject", func() error {
			_, err := create(podYAML(routedNS, "nohook", false))
			return err
		})
		_, _ = kubectl("-n", routedNS, "delete", "pod", "nohook", "--now", "--ignore-not-found")
	})

	mustKubectl(t, "delete", name)
	// The API server takes a moment to drop the webhook. Until then the pod is injected
	// and admitted, so it is removed and tried again.
	policy := "podexit-require-sidecar-" + releaseNS
	pollUntil(t, time.Minute, "the policy to deny the plain pod", func() error {
		_, err := create(podYAML(routedNS, "nohook", false))
		if err == nil {
			_, _ = kubectl("-n", routedNS, "delete", "pod", "nohook", "--now")
			return fmt.Errorf("the plain pod was admitted")
		}
		if !strings.Contains(err.Error(), policy) {
			t.Fatalf("the plain pod was refused, but not by %s: %v", policy, err)
		}
		return nil
	})
}

// An ephemeral container with NET_ADMIN could remove the leak lock, the guard policy
// denies it. A restricted one stays possible.
func TestEphemeralContainerGuard(t *testing.T) {
	startPod(t, routedNS, "debug")

	out, err := kubectl("-n", routedNS, "debug", "pod/debug", "--image="+toolsImg+":e2e", "-c", "netadmin",
		"--profile=netadmin", "--", "sleep", "60")
	if err == nil {
		t.Fatalf("an ephemeral container with NET_ADMIN was admitted: %s", out)
	}
	if !strings.Contains(err.Error(), "ephemeral containers") {
		t.Fatalf("the ephemeral container was refused for another reason: %v", err)
	}
	mustKubectl(t, "-n", routedNS, "debug", "pod/debug", "--image="+toolsImg+":e2e", "-c", "plain",
		"--profile=restricted", "--", "sleep", "60")
}

// A new sidecar image would run with NET_ADMIN next to the leak lock, the guard policy
// keeps the one of the webhook. The images of the other containers stay changeable.
func TestSidecarImageGuard(t *testing.T) {
	startPod(t, routedNS, "swap")

	out, err := kubectl("-n", routedNS, "set", "image", "pod/swap", "podexit-client="+toolsImg+":e2e")
	if err == nil {
		t.Fatalf("a new sidecar image was admitted: %s", out)
	}
	if !strings.Contains(err.Error(), "podexit-client sidecar cannot change") {
		t.Fatalf("the sidecar image change was refused for another reason: %v", err)
	}
	mustKubectl(t, "-n", routedNS, "set", "image", "pod/swap", "app="+toolsImg+":other")
}

// inPodNetns runs cmd in the network namespace of a pod from its node. The pod itself
// holds no capability, so this stands for anything that removes the rules from outside.
func inPodNetns(t *testing.T, ns, pod, cmd string) (string, error) {
	t.Helper()
	script := fmt.Sprintf(`id=$(crictl pods --namespace %s --name '^%s$' --state ready -q | head -n1)
pid=$(crictl inspectp -o go-template --template '{{.info.pid}}' "$id")
exec nsenter -t "$pid" -n sh -s`, ns, pod)
	var stderr strings.Builder
	c := exec.Command("docker", "exec", "-i", appNode, "sh", "-c", script)
	c.Stdin, c.Stderr = strings.NewReader(cmd+"\n"), &stderr
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("in the netns of %s/%s: %w: %s", ns, pod, err, stderr.String())
	}
	return strings.TrimSpace(string(out)), nil
}

var (
	npOnce     sync.Once
	npChecked  bool
	npEnforced bool
)

// requireNetworkPolicy skips the test when the CNI does not enforce NetworkPolicy. The
// skip names the CNI, so a run shows which CNI has no second layer. The check runs once.
func requireNetworkPolicy(t *testing.T) {
	t.Helper()
	npOnce.Do(func() { npEnforced = probeNetworkPolicy(t) })
	if !npChecked {
		t.Fatal("the NetworkPolicy check of an earlier test did not finish")
	}
	if !npEnforced {
		t.Skipf("the CNI %s does not enforce NetworkPolicy, the second layer of the leak lock cannot be tested", cni)
	}
}

// probeNetworkPolicy denies all ingress to a plain pod and reports whether a request
// from another pod fails.
func probeNetworkPolicy(t *testing.T) bool {
	t.Helper()
	const policy = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: np-check
  namespace: ` + worldNS + `
spec:
  podSelector: {matchLabels: {e2e: np-server}}
  policyTypes: [Ingress]
`
	const server = `apiVersion: v1
kind: Pod
metadata:
  name: np-server
  namespace: ` + worldNS + `
  labels: {e2e: np-server}
spec:
  nodeName: %s
  terminationGracePeriodSeconds: 0
  containers:
    - name: app
      image: ` + toolsImg + `:e2e
      imagePullPolicy: Never
      command: [httpd, -f, -p, "8080", -h, /tmp]
`
	_, _ = kubectl("-n", worldNS, "delete", "pod", "np-server", "np-client", "--now", "--ignore-not-found")
	for _, manifest := range []string{fmt.Sprintf(server, appNode), podYAML(worldNS, "np-client", false)} {
		if _, err := create(manifest); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = kubectl("-n", worldNS, "delete", "pod", "np-server", "np-client", "--now", "--wait=false")
		_, _ = kubectl("-n", worldNS, "delete", "networkpolicy", "np-check", "--ignore-not-found")
	})
	mustKubectl(t, "-n", worldNS, "wait", "--for=condition=Ready", "pod/np-server", "pod/np-client", "--timeout=2m")
	ip := mustKubectl(t, "-n", worldNS, "get", "pod", "np-server", "-o", "jsonpath={.status.podIP}")
	probe := func() error {
		_, err := exe(worldNS, "np-client", "curl -s -m 3 -o /dev/null http://"+ip+":8080/")
		return err
	}
	if err := probe(); err != nil {
		t.Fatalf("the check pod is not reachable before the policy: %v", err)
	}
	if _, err := create(policy); err != nil {
		t.Fatal(err)
	}
	// A CNI programs the policy asynchronously.
	deadline := time.Now().Add(30 * time.Second)
	for probe() == nil {
		if time.Now().After(deadline) {
			npChecked = true
			return false
		}
		time.Sleep(2 * time.Second)
	}
	npChecked = true
	t.Logf("the CNI %s enforces NetworkPolicy", cni)
	return true
}

// Without a gateway and with the client rules removed, the default NetworkPolicy still
// keeps the pod from reaching anything but the gateway.
func TestLeakLock(t *testing.T) {
	requireNetworkPolicy(t)
	startPod(t, routedNS, "leak")
	if _, err := seenBy(routedNS, "leak"); err != nil {
		t.Fatalf("the echo server is not reachable through the gateway: %v", err)
	}

	dep := mustKubectl(t, "-n", releaseNS, "get", "deploy", "-l", "app.kubernetes.io/component=gateway", "-o", "name")
	t.Cleanup(func() {
		_, _ = kubectl("-n", releaseNS, "scale", dep, "--replicas=1")
		_, _ = kubectl("-n", releaseNS, "rollout", "status", dep, "--timeout=3m")
	})
	mustKubectl(t, "-n", releaseNS, "scale", dep, "--replicas=0")
	mustKubectl(t, "-n", releaseNS, "wait", "--for=delete", "pod", "-l", "app.kubernetes.io/component=gateway", "--timeout=2m")

	if out, err := exe(routedNS, "leak", echoCmd()); err == nil {
		t.Fatalf("the pod reached the echo server without a gateway: %q", out)
	}
	rules, err := inPodNetns(t, routedNS, "leak", "nft list table inet podexit-client")
	if err != nil {
		t.Fatalf("the client table is missing: %v", err)
	}
	t.Logf("client table before removal:\n%s", rules)

	routes, _ := inPodNetns(t, routedNS, "leak", "ip route")
	t.Logf("routes before:\n%s", routes)
	// Drop the client rules and send everything out of eth0 like an unrouted pod would.
	if out, err := inPodNetns(t, routedNS, "leak", `nft delete table inet podexit-client &&
		gw=$(ip -4 route show dev eth0 | awk '/ via /{print $3; exit}')
		ip route replace default ${gw:+via $gw} dev eth0`); err != nil {
		t.Fatalf("tearing down the client rules: %v: %s", err, out)
	}
	routes, _ = inPodNetns(t, routedNS, "leak", "ip route get "+echoIP)
	t.Logf("route to the echo server after: %s", routes)
	if !strings.Contains(routes, "dev eth0") {
		t.Fatalf("the route to the echo server does not use eth0: %s", routes)
	}
	if out, err := exe(routedNS, "leak", echoCmd()); err == nil {
		t.Fatalf("the pod leaked to the echo server: %q", out)
	}
}

// The default client policy has no kube-dns rule, so a routed pod cannot ask kube-dns
// directly, and cluster names still resolve through the gateway.
func TestKubeDNSOnlyThroughGateway(t *testing.T) {
	// The leak lock lets a routed pod reach every cluster address, the NetworkPolicy
	// limits it to the gateway.
	requireNetworkPolicy(t)
	startPod(t, routedNS, "dns-c")

	if out, err := exe(routedNS, "dns-c", "dig +short +time=3 +tries=1 @"+kubeDNS+" A kubernetes.default.svc.cluster.local"); err == nil {
		t.Fatalf("kube-dns answered a routed pod directly: %q", out)
	}
	pollUntil(t, time.Minute, "the cluster name through the gateway", func() error {
		out, err := exe(routedNS, "dns-c", "dig +short +time=3 +tries=1 A kubernetes.default.svc.cluster.local")
		if err != nil {
			return err
		}
		if out == "" {
			return fmt.Errorf("kubernetes.default.svc.cluster.local resolved to nothing")
		}
		return nil
	})
}

// A pod name resolves to its tunnel address through the gateway, and the address
// resolves back.
func TestDNS(t *testing.T) {
	startPod(t, routedNS, "dns-a")
	startPod(t, routedNS, "dns-b")

	podIP := mustKubectl(t, "-n", routedNS, "get", "pod", "dns-a", "-o", "jsonpath={.status.podIP}")
	parts := strings.Split(podIP, ".")
	if len(parts) != 4 {
		t.Fatalf("pod IP %q is not IPv4", podIP)
	}
	// The pod CIDR is a /16, so the IPv4 tunnel address keeps the last two octets in 198.18.0.0/16.
	tunnelIP := "198.18." + parts[2] + "." + parts[3]
	name := "dns-a." + routedNS + ".podexit.internal"

	pollUntil(t, time.Minute, "the forward lookup", func() error {
		out, err := exe(routedNS, "dns-b", "dig +short +time=3 +tries=1 A "+name)
		if err != nil {
			return err
		}
		if out != tunnelIP {
			return fmt.Errorf("%s resolved to %q, want %s", name, out, tunnelIP)
		}
		return nil
	})
	pollUntil(t, time.Minute, "the reverse lookup", func() error {
		out, err := exe(routedNS, "dns-b", "dig +short +time=3 +tries=1 -x "+tunnelIP)
		if err != nil {
			return err
		}
		if strings.TrimSuffix(out, ".") != name {
			return fmt.Errorf("%s resolved back to %q, want %s", tunnelIP, out, name)
		}
		return nil
	})
}

const staleDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: stale
  namespace: ` + routedNS + `
spec:
  replicas: 1
  selector: {matchLabels: {app: stale}}
  template:
    metadata:
      labels: {app: stale, e2e: client}
    spec:
      nodeName: %s
      terminationGracePeriodSeconds: 0
      containers:
        - name: app
          image: ` + toolsImg + `:e2e
          imagePullPolicy: Never
          command: [sleep, infinity]
`

// stalePod returns the name and digest of the one pod of the Deployment that is not
// terminating, "" for both while there is none or more than one.
func stalePod(t *testing.T) (name, digest string) {
	t.Helper()
	out := mustKubectl(t, "-n", routedNS, "get", "pod", "-l", "app=stale", "-o",
		`jsonpath={range .items[*]}{.metadata.name}{"|"}{.metadata.deletionTimestamp}{"|"}{.metadata.annotations.`+annInjected+`}{"\n"}{end}`)
	var live [][]string
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		if f := strings.Split(line, "|"); len(f) == 3 && f[1] == "" {
			live = append(live, f)
		}
	}
	if len(live) != 1 {
		return "", ""
	}
	return live[0][0], live[0][2]
}

// A replaced gateway has another pod IP. The clients ask the ClusterIP of the Service,
// learn the new pod IP and retarget the tunnel, so a running pod reaches the echo server
// again without a restart.
func TestClientFollowsTheGatewayPod(t *testing.T) {
	startPod(t, routedNS, "exit")
	oldIP := gatewayPod(t, "podIP")
	mustKubectl(t, "-n", releaseNS, "delete", "pod", "-l",
		"app.kubernetes.io/component=gateway,app.kubernetes.io/instance=podexit", "--wait=true")
	pollUntil(t, 3*time.Minute, "a new gateway pod", func() error {
		out, err := kubectl("-n", releaseNS, "get", "pod", "-l",
			"app.kubernetes.io/component=gateway,app.kubernetes.io/instance=podexit",
			"-o", `jsonpath={.items[0].status.podIP}{" "}{.items[0].status.containerStatuses[0].ready}`)
		if err != nil {
			return err
		}
		if f := strings.Fields(out); len(f) != 2 || f[0] == oldIP || f[1] != "true" {
			return fmt.Errorf("gateway pod %q, old IP %s", out, oldIP)
		}
		return nil
	})
	gwHost, gwPod := gatewayPod(t, "hostIP"), gatewayPod(t, "podIP")
	pollUntil(t, 2*time.Minute, "the pod to follow the new gateway", func() error {
		out, err := seenBy(routedNS, "exit")
		if err != nil {
			return err
		}
		if out != gwHost && out != gwPod {
			return fmt.Errorf("echo saw %q, want the new gateway %s or its node %s", out, gwPod, gwHost)
		}
		return nil
	})
}

// A sidecar rendered by an older configuration is evicted by the controller, and its
// Deployment creates a pod with the new render. It runs last, as it changes the chart values.
func TestStaleSidecarEvicted(t *testing.T) {
	if readyTimedOut.Load() {
		t.Fatal("an earlier routed pod did not become Ready, so this test does not wait for another one")
	}
	_, _ = kubectl("-n", routedNS, "delete", "deploy", "stale", "--now", "--ignore-not-found")
	if _, err := create(fmt.Sprintf(staleDeployment, appNode)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = kubectl("-n", routedNS, "delete", "deploy", "stale", "--now", "--wait=false") })
	diagnoseOnFailure(t, routedNS, "-l", "app=stale")
	mustKubectl(t, "-n", routedNS, "rollout", "status", "deploy/stale", "--timeout=3m")
	oldName, oldDigest := stalePod(t)
	if oldDigest == "" {
		t.Fatalf("pod %s has no injected digest", oldName)
	}

	// tunnel.mtu is a shared argument, so it changes the configDigest and with it the
	// digest of the sidecar.
	if err := helmPodexit("--set", "tunnel.mtu=1400"); err != nil {
		t.Fatal(err)
	}
	pollUntil(t, 3*time.Minute, "the stale pod to be replaced", func() error {
		name, digest := stalePod(t)
		if name == "" || name == oldName || digest == "" {
			return fmt.Errorf("pod %s still runs, digest %s", oldName, oldDigest)
		}
		if digest == oldDigest {
			return fmt.Errorf("new pod %s has the old digest %s", name, digest)
		}
		return nil
	})
}

// A sidecar that still works with the gateway waits for the eviction window, and the
// controller replaces it once the window is open. tunnel.timeout is a shared argument
// outside the wire digest. It runs last, as it changes the chart values.
func TestCompatibleStalePodWaitsForTheWindow(t *testing.T) {
	// The values of the earlier test must not differ from the ones below in the wire digest.
	if err := helmPodexit(); err != nil {
		t.Fatal(err)
	}
	_, _ = kubectl("-n", routedNS, "delete", "deploy", "stale", "--now", "--ignore-not-found")
	if _, err := create(fmt.Sprintf(staleDeployment, appNode)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = kubectl("-n", routedNS, "delete", "deploy", "stale", "--now", "--wait=false") })
	mustKubectl(t, "-n", routedNS, "rollout", "status", "deploy/stale", "--timeout=3m")
	oldName, oldDigest := stalePod(t)
	if oldDigest == "" {
		t.Fatalf("pod %s has no injected digest", oldName)
	}

	closed := time.Now().UTC().Add(2 * time.Hour)
	window := closed.Format("15:04") + "-" + closed.Add(time.Hour).Format("15:04")
	if err := helmPodexit("--set", "tunnel.timeout=45s", "--set", "evict.window="+window); err != nil {
		t.Fatal(err)
	}
	// The controller of the new release evicts every 5s, so a minute without a
	// replacement shows that the closed window holds the pod.
	time.Sleep(time.Minute)
	if name, digest := stalePod(t); name != oldName || digest != oldDigest {
		t.Fatalf("pod %s with digest %s replaced by %s outside the window %s", oldName, oldDigest, name, window)
	}

	if err := helmPodexit("--set", "tunnel.timeout=45s"); err != nil {
		t.Fatal(err)
	}
	pollUntil(t, 3*time.Minute, "the compatible stale pod to be replaced", func() error {
		name, digest := stalePod(t)
		if name == "" || name == oldName || digest == "" {
			return fmt.Errorf("pod %s still runs, digest %s", oldName, oldDigest)
		}
		return nil
	})
}

// probedPodYAML renders a pod whose readiness probe is a kubelet TCP probe, which arrives
// over eth0 from the node.
func probedPodYAML(ns, name string) string {
	return strings.Replace(podYAML(ns, name, false), "      command: [sleep, infinity]\n",
		"      command: [httpd, -f, -p, \"8080\"]\n      readinessProbe:\n        tcpSocket: {port: 8080}\n        periodSeconds: 2\n", 1)
}

// With cluster.localCIDRs empty, a routed pod still passes its kubelet probe, since the
// reply leaves over eth0, and reaches the internet through the gateway. It runs last, as
// it changes the chart values.
func TestEmptyLocalCIDRs(t *testing.T) {
	t.Cleanup(func() { _ = helmPodexit() })
	if err := helmPodexit("--set", "cluster.localCIDRs=null"); err != nil {
		t.Fatal(err)
	}
	startPodYAML(t, routedNS, "empty", probedPodYAML(routedNS, "empty"))
	gwHost, gwPod := gatewayPod(t, "hostIP"), gatewayPod(t, "podIP")
	pollUntil(t, time.Minute, "the echo server to see the gateway", func() error {
		got, err := seenBy(routedNS, "empty")
		if err != nil {
			return err
		}
		if got != gwHost && got != gwPod {
			return fmt.Errorf("echo saw %q, want the gateway %s or its node %s", got, gwPod, gwHost)
		}
		return nil
	})
}

const (
	vpnServerAddr = "10.99.0.1"
	vpnClientAddr = "10.99.0.2"
	vpnDNSName    = "vpn-dns.example"
	vpnDNSAddr    = "192.0.2.7"
	vpnPort       = "51820"
)

// vpnValues renders chart values that put a WireGuard client container into the
// gateway pod. The echo container is the VPN server. The gateway reaches the echo
// server through the tunnel, so the echo server sees the VPN address of the client.
func vpnValues(clientKey, serverPub string) string {
	return fmt.Sprintf(`exit:
  vpn:
    interface: wg0
dns:
  upstream: %[7]s
gateway:
  extraContainers:
    - name: wireguard
      image: %[3]s:e2e
      imagePullPolicy: Never
      securityContext:
        capabilities:
          add: [NET_ADMIN]
      command: [sh, -c]
      args:
        - |
          set -e
          route=$(ip route get %[1]s | head -1)
          via=$(echo "$route" | sed -n 's/.* via \([^ ]*\) .*/\1/p')
          dev=$(echo "$route" | sed -n 's/.* dev \([^ ]*\) .*/\1/p')
          ip route replace %[1]s/32 ${via:+via $via} dev "$dev"
          ip link add wg0 type wireguard
          ip addr add %[4]s/24 dev wg0
          echo %[5]s | wg set wg0 private-key /dev/stdin peer %[6]s endpoint %[1]s:%[2]s allowed-ips 0.0.0.0/0
          ip link set wg0 up mtu 1380
          ip route replace default dev wg0
          exec sleep infinity
`, echoIP, vpnPort, toolsImg, vpnClientAddr, clientKey, serverPub, vpnServerAddr)
}

// startVPNServer makes the echo container the VPN server and returns the values of the
// gateway pod that connect to it.
func startVPNServer(t *testing.T) string {
	t.Helper()
	gen := func(cmd string) string {
		out, err := run("docker", "exec", echoName, "sh", "-c", cmd)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	serverKey, clientKey := gen("wg genkey"), gen("wg genkey")
	serverPub := gen("echo " + serverKey + " | wg pubkey")
	clientPub := gen("echo " + clientKey + " | wg pubkey")
	_, _ = run("docker", "exec", echoName, "ip", "link", "del", "wgsrv")
	setup := fmt.Sprintf("ip link add wgsrv type wireguard && ip addr add %s/24 dev wgsrv && echo %s | wg set wgsrv private-key /dev/stdin listen-port %s peer %s allowed-ips %s/32 && ip link set wgsrv up",
		vpnServerAddr, serverKey, vpnPort, clientPub, vpnClientAddr)
	gen(setup)
	t.Cleanup(func() { _, _ = run("docker", "exec", echoName, "ip", "link", "del", "wgsrv") })
	// The resolver behind the VPN, as the gateway upstream: it is reached over the exit
	// interface, to which the gateway binds its upstream sockets.
	gen(fmt.Sprintf("echo '%s %s' > /tmp/dnsd.conf", vpnDNSName, vpnDNSAddr))
	if _, err := run("docker", "exec", "-d", echoName, "dnsd", "-c", "/tmp/dnsd.conf", "-i", vpnServerAddr, "-p", "53"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = run("docker", "exec", echoName, "pkill", "dnsd") })
	// The default gateway NetworkPolicy has no egress to the VPN server, so the test adds it.
	policy := fmt.Sprintf(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: e2e-vpn-endpoint
  namespace: %s
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/instance: podexit
      app.kubernetes.io/component: gateway
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock: {cidr: %s/32}
      ports:
        - {protocol: UDP, port: %s}
`, releaseNS, echoIP, vpnPort)
	if _, err := kubectl("create", "namespace", releaseNS); err != nil && !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
	if _, err := create(policy); err != nil && !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = kubectl("-n", releaseNS, "delete", "networkpolicy", "e2e-vpn-endpoint", "--ignore-not-found")
	})
	path := filepath.Join(t.TempDir(), "vpn-values.yaml")
	if err := os.WriteFile(path, []byte(vpnValues(clientKey, serverPub)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The gateway in vpn mode with an empty cluster.localCIDRs: it becomes Ready, a routed pod
// passes its kubelet probe, reaches the VPN server through the VPN, resolves a name from the
// resolver behind the VPN and a cluster DNS name. The
// gateway reaches the API server, the cluster DNS and the pod network over eth0 on its own,
// since the VPN container owns the default route. It runs last, as it changes the chart
// values.
func TestVPNModeEmptyLocalCIDRs(t *testing.T) {
	values := startVPNServer(t)
	t.Cleanup(func() { _ = helmPodexit() })
	if err := helmPodexit("-f", values, "--set", "cluster.localCIDRs=null"); err != nil {
		diagnoseControl()
		diagnoseGatewayNetwork()
		t.Fatal(err)
	}
	startPodYAML(t, routedNS, "vpn-empty", probedPodYAML(routedNS, "vpn-empty"))
	// The address of the VPN server is reached through the tunnel only, as the route to the
	// endpoint address of the echo container leaves over eth0.
	pollUntil(t, time.Minute, "the echo server to see the VPN address", func() error {
		out, err := exe(routedNS, "vpn-empty", fmt.Sprintf("curl -s -m 5 http://%s:8080/cgi-bin/ip", vpnServerAddr))
		if err != nil {
			return err
		}
		got := strings.TrimSuffix(strings.TrimPrefix(out, "[::ffff:"), "]")
		if got != vpnClientAddr {
			return fmt.Errorf("echo saw %q, want the VPN address %s", got, vpnClientAddr)
		}
		return nil
	})
	pollUntil(t, time.Minute, "a name outside the cluster to resolve through the VPN", func() error {
		out, err := exe(routedNS, "vpn-empty", "dig +short +time=3 +tries=1 A "+vpnDNSName)
		if err != nil {
			return err
		}
		if out != vpnDNSAddr {
			return fmt.Errorf("%s resolved to %q, want %s", vpnDNSName, out, vpnDNSAddr)
		}
		return nil
	})
	want := mustKubectl(t, "get", "svc", "kubernetes", "-o", "jsonpath={.spec.clusterIP}")
	pollUntil(t, time.Minute, "a cluster DNS name to resolve", func() error {
		out, err := exe(routedNS, "vpn-empty", "dig +short +time=3 +tries=1 A kubernetes.default.svc.cluster.local")
		if err != nil {
			return err
		}
		if out != want {
			return fmt.Errorf("kubernetes.default.svc.cluster.local resolved to %q, want %s", out, want)
		}
		return nil
	})
}
