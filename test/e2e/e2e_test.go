//go:build e2e

// SPDX-License-Identifier: GPL-3.0-only

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"text/template"
	"time"
)

const (
	releaseNS = "podexit"
	routedNS  = "routed"
	worldNS   = "world"
	image     = "podexit"
	toolsImg  = "podexit-e2e-tools"
	kindNode  = "kindest/node:v1.37.0"
	// README.md names these versions, hack/check-chart.sh compares them.
	ciliumVer = "1.20.5"
	calicoVer = "v3.33.1"
	// The other CNIs are applied from the manifest of their release.
	flannelVer    = "v0.28.11"
	kubeRouterVer = "v2.12.0"
	// cniPluginsVer is the release of the bridge plugin that flannel delegates to and the
	// kind node image does not contain.
	cniPluginsVer = "v1.10.0"
	repoRoot      = "../.."
	podCIDR       = "10.244.0.0/16"
	svcCIDR       = "10.96.0.0/16"
)

var (
	cluster = envOr("E2E_CLUSTER", "podexit-e2e")
	driver  = envOr("E2E_DRIVER", "fou")
	// cni is one of cnis.
	cni = envOr("E2E_CNI", "cilium")
	// vxlanPort is the UDP port of the vxlan driver, the chart default if empty.
	vxlanPort = envOr("E2E_VXLAN_PORT", "")
	kubeCtx   = "kind-" + cluster

	// gwNode runs the gateway, appNode runs the routed pods.
	gwNode  = cluster + "-worker"
	appNode = cluster + "-worker2"

	echoName string
	echoIP   string
	imageTag string
	// kubeDNS is the ClusterIP of kube-dns.
	kubeDNS string
	// baseSets are the chart values that depend on the cluster.
	baseSets []string
)

// cnis are the values of E2E_CNI. Kindnet is the default CNI of kind.
var cnis = []string{"cilium", "kindnet", "calico", "flannel", "kube-router"}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func TestMain(m *testing.M) {
	code := 1
	if err := setup(); err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
	} else {
		code = m.Run()
	}
	// E2E_DIAGNOSE prints the cluster state of a passing run too.
	if code != 0 || os.Getenv("E2E_DIAGNOSE") != "" {
		diagnose()
	}
	if os.Getenv("E2E_KEEP") == "" {
		_ = stream(exec.Command("kind", "delete", "cluster", "--name", cluster))
	}
	if echoName != "" {
		_, _ = run("docker", "rm", "-f", echoName)
	}
	os.Exit(code)
}

func setup() error {
	fmt.Fprintf(os.Stderr, "e2e: driver %s, cni %s, vxlan port %q, cluster %s\n", driver, cni, vxlanPort, cluster)
	if !slices.Contains(cnis, cni) {
		return fmt.Errorf("E2E_CNI %q is not one of %s", cni, strings.Join(cnis, ", "))
	}
	if out, _ := run("kind", "get", "clusters"); !slices.Contains(strings.Fields(out), cluster) {
		if err := createCluster(); err != nil {
			return err
		}
	}
	if err := buildImages(); err != nil {
		return err
	}
	if err := installCluster(); err != nil {
		return err
	}
	if err := startEcho(); err != nil {
		return err
	}
	return installPodexit()
}

// createCluster renders kind.yaml, which leaves the default CNI (kindnet) in place
// only for E2E_CNI=kindnet.
func createCluster() error {
	tmpl, err := template.ParseFiles("kind.yaml")
	if err != nil {
		return err
	}
	var conf strings.Builder
	if err := tmpl.Execute(&conf, map[string]bool{"DisableDefaultCNI": cni != "kindnet"}); err != nil {
		return err
	}
	cmd := exec.Command("kind", "create", "cluster", "--name", cluster, "--image", kindNode, "--config", "-")
	cmd.Stdin = strings.NewReader(conf.String())
	return stream(cmd)
}

func buildImages() error {
	if os.Getenv("E2E_SKIP_BUILD") == "" {
		if err := stream(exec.Command("docker", "build", "-t", image+":e2e", repoRoot)); err != nil {
			return err
		}
		if err := stream(exec.Command("docker", "build", "-t", toolsImg+":e2e", "tools")); err != nil {
			return err
		}
	}
	// Tagged by content, so a rebuilt image changes the pod templates and rolls them.
	id, err := run("docker", "image", "inspect", "-f", "{{.Id}}", image+":e2e")
	if err != nil {
		return err
	}
	imageTag = "e2e-" + strings.TrimPrefix(id, "sha256:")[:12]
	if _, err := run("docker", "tag", image+":e2e", image+":"+imageTag); err != nil {
		return err
	}
	for _, ref := range []string{image + ":" + imageTag, toolsImg + ":e2e"} {
		if err := stream(exec.Command("kind", "load", "docker-image", "--name", cluster, ref)); err != nil {
			return err
		}
	}
	return nil
}

// step is a helm or kubectl command of the cluster setup. A manifest step fetches url,
// applies the replacements (pairs of old and new text) and feeds the result to cmd.
type step struct {
	cmd      []string
	stdin    string
	url      string
	replaces []string
	// nodeSh runs on every kind node through docker exec.
	nodeSh string
}

// bridgePlugin installs the bridge CNI plugin on the node, k3s ships it with flannel.
const bridgePlugin = `set -e; a=$(uname -m); case $a in aarch64) a=arm64;; x86_64) a=amd64;; esac
curl -fsSL https://github.com/containernetworking/plugins/releases/download/` + cniPluginsVer + `/cni-plugins-linux-$a-` + cniPluginsVer + `.tgz |
  tar -xz -C /opt/cni/bin ./bridge`

// manifest applies the manifest at url server side, which the large CRDs of Calico need.
func manifest(url string, replaces ...string) step {
	return step{cmd: []string{"kubectl", "apply", "--server-side", "--force-conflicts", "-f", "-"}, url: url, replaces: replaces}
}

// rollout waits for a DaemonSet of the CNI.
func rollout(ns, ds string) step {
	return step{cmd: []string{"kubectl", "-n", ns, "rollout", "status", "ds/" + ds, "--timeout=5m"}}
}

// calicoInstallation installs Calico with the pod CIDR of kind.yaml. The kind nodes
// share a layer 2 segment, so BGP routes the pod CIDR without encapsulation.
const calicoInstallation = `apiVersion: operator.tigera.io/v1
kind: Installation
metadata:
  name: default
spec:
  calicoNetwork:
    bgp: Enabled
    ipPools:
      - cidr: ` + podCIDR + `
        encapsulation: None
        natOutgoing: Enabled
        nodeSelector: all()
`

// cniSteps installs the CNI. Kindnet comes with kind. Cilium and Calico route between
// the nodes natively, so no encapsulation runs under the tunnel. Flannel runs its
// default vxlan overlay, kube-router routes natively. kube-proxy stays with all of them.
func cniSteps() []step {
	switch cni {
	case "cilium":
		// policyCIDRMatchMode=nodes, or an ipBlock egress rule to the API server node
		// would not match a node address.
		return []step{{cmd: []string{"helm", "upgrade", "--install", "cilium", "cilium", "--repo", "https://helm.cilium.io",
			"--version", ciliumVer, "-n", "kube-system", "--wait", "--timeout", "8m",
			"--set", "ipam.mode=kubernetes",
			"--set", "policyCIDRMatchMode=nodes",
			"--set", "routingMode=native",
			"--set", "ipv4NativeRoutingCIDR=" + podCIDR,
			"--set", "autoDirectNodeRoutes=true",
			"--set", "kubeProxyReplacement=false",
			"--set", "operator.replicas=1"}}}
	case "calico":
		// The chart cannot create the Installation in the same release, the operator
		// registers its CRDs when it starts.
		return []step{
			{cmd: []string{"helm", "upgrade", "--install", "calico", "tigera-operator", "--repo", "https://docs.tigera.io/calico/charts",
				"--version", calicoVer, "-n", "tigera-operator", "--create-namespace", "--wait", "--timeout", "5m",
				"--set", "installation.enabled=false", "--set", "apiServer.enabled=false",
				"--set", "goldmane.enabled=false", "--set", "whisker.enabled=false"}},
			{cmd: []string{"kubectl", "wait", "--for=create", "crd/installations.operator.tigera.io", "--timeout=2m"}},
			{cmd: []string{"kubectl", "wait", "--for=condition=Established", "crd/installations.operator.tigera.io", "--timeout=2m"}},
			{cmd: []string{"kubectl", "create", "-f", "-"}, stdin: calicoInstallation},
			{cmd: []string{"kubectl", "wait", "--for=create", "tigerastatus/calico", "--timeout=2m"}},
			{cmd: []string{"kubectl", "wait", "--for=condition=Available", "tigerastatus/calico", "--timeout=8m"}},
		}
	case "flannel":
		return []step{
			{nodeSh: bridgePlugin},
			manifest("https://github.com/flannel-io/flannel/releases/download/" + flannelVer + "/kube-flannel.yml"),
			rollout("kube-flannel", "kube-flannel-ds")}
	case "kube-router":
		// The manifest names the image without a tag.
		return []step{
			manifest("https://raw.githubusercontent.com/cloudnativelabs/kube-router/"+kubeRouterVer+"/daemonset/kubeadm-kuberouter.yaml",
				"image: docker.io/cloudnativelabs/kube-router\n", "image: docker.io/cloudnativelabs/kube-router:"+kubeRouterVer+"\n"),
			rollout("kube-system", "kube-router")}
	}
	return nil
}

// fetch returns the body of url.
func fetch(url string) (string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// installCluster installs the CNI, the only prerequisite of the chart: the controller
// keeps its own webhook certificate.
func installCluster() error {
	for _, s := range cniSteps() {
		if s.nodeSh != "" {
			for _, n := range []string{"control-plane", "worker", "worker2"} {
				if err := stream(exec.Command("docker", "exec", cluster+"-"+n, "sh", "-c", s.nodeSh)); err != nil {
					return err
				}
			}
			continue
		}
		ctxFlag := "--context"
		if s.cmd[0] == "helm" {
			ctxFlag = "--kube-context"
		}
		if s.url != "" {
			body, err := fetch(s.url)
			if err != nil {
				return err
			}
			for i := 0; i+1 < len(s.replaces); i += 2 {
				if !strings.Contains(body, s.replaces[i]) {
					return fmt.Errorf("%s has no %q", s.url, s.replaces[i])
				}
				body = strings.ReplaceAll(body, s.replaces[i], s.replaces[i+1])
			}
			s.stdin = body
		}
		cmd := exec.Command(s.cmd[0], append([]string{ctxFlag, kubeCtx}, s.cmd[1:]...)...)
		if s.stdin != "" {
			cmd.Stdin = strings.NewReader(s.stdin)
		}
		if err := stream(cmd); err != nil {
			return err
		}
	}
	if err := stream(exec.Command("kubectl", "--context", kubeCtx, "wait", "--for=condition=Ready", "node", "--all", "--timeout=5m")); err != nil {
		return err
	}
	for _, n := range []string{routedNS, worldNS} {
		if _, err := run("kubectl", "--context", kubeCtx, "create", "namespace", n); err != nil &&
			!strings.Contains(err.Error(), "already exists") {
			return err
		}
	}
	return nil
}

// startEcho runs an HTTP server on the kind network that answers with the source
// address of the request. It has NET_ADMIN for the VPN server of the vpn mode case. It sits outside every local CIDR, so routed pods reach it
// only through the gateway.
func startEcho() error {
	echoName = cluster + "-echo"
	_, _ = run("docker", "rm", "-f", echoName)
	script := `mkdir -p /www/cgi-bin && printf '#!/bin/sh\necho Content-type: text/plain\necho\necho $REMOTE_ADDR\n' > /www/cgi-bin/ip && chmod +x /www/cgi-bin/ip && exec httpd -f -p 8080 -h /www`
	if _, err := run("docker", "run", "-d", "--name", echoName, "--network", "kind", "--cap-add", "NET_ADMIN", "--entrypoint", "sh",
		toolsImg+":e2e", "-c", script); err != nil {
		return err
	}
	ip, err := run("docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "kind").IPAddress}}`, echoName)
	if err != nil {
		return err
	}
	echoIP = ip
	return nil
}

func installPodexit() error {
	cp, err := run("docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "kind").IPAddress}}`, cluster+"-control-plane")
	if err != nil {
		return err
	}
	dns, err := kubectl("-n", "kube-system", "get", "svc", "kube-dns", "-o", "jsonpath={.spec.clusterIP}")
	if err != nil {
		return err
	}
	kubeDNS = dns
	// The echo server is on the kind network 172.18.0.0/16, outside the local CIDRs below,
	// so the routed pods reach it through the gateway. The cluster DNS, the exit and the
	// DNS upstream take the chart defaults.
	baseSets = []string{
		"--set", "routedNamespaces={" + routedNS + "}",
		"--set", "cluster.podCIDRIPv4=" + podCIDR,
		"--set", "cluster.serviceCIDRs={" + svcCIDR + "}",
		"--set", "cluster.localCIDRs={" + podCIDR + "," + svcCIDR + "}",
		"--set", "cluster.apiServerCIDRs={" + cp + "/32}",
	}
	return helmPodexit()
}

// helmPodexit installs or upgrades the chart from the working tree with the e2e
// values. extra comes after them, so it can override. Every call sets all values, so
// a value from an earlier call does not stay.
func helmPodexit(extra ...string) error {
	args := []string{"--kube-context", kubeCtx, "upgrade", "--install", "podexit", repoRoot + "/charts/podexit",
		"-n", releaseNS, "--create-namespace", "--wait", "--timeout", "5m",
		"--set", "image.repository=" + image, "--set", "image.tag=" + imageTag, "--set", "image.pullPolicy=Never",
		"--set", "tunnel.ipv6=", "--set", "tunnel.driver=" + driver,
		"--set", "evict.interval=5s",
		"--set", `gateway.nodeSelector.kubernetes\.io/hostname=` + gwNode,
	}
	if vxlanPort != "" {
		args = append(args, "--set", "tunnel.vxlan.port="+vxlanPort)
	}
	args = append(append(args, baseSets...), extra...)
	return stream(exec.Command("helm", args...))
}

// diagnose prints the cluster state of a failed run.
func diagnose() {
	args := [][]string{
		{"get", "nodes,pods", "-A", "-o", "wide"},
		{"-n", routedNS, "get", "events", "--sort-by=.lastTimestamp"},
		{"-n", releaseNS, "get", "events", "--sort-by=.lastTimestamp"},
	}
	if cni == "cilium" {
		args = append(args, []string{"-n", "kube-system", "exec", "ds/cilium", "--", "cilium-dbg", "status", "--brief"})
	}
	for _, a := range args {
		diagnoseStep(a...)
	}
	diagnoseControl()
}

// diagnoseControl prints the logs of the gateway and the controller.
func diagnoseControl() {
	diagnoseStep("-n", releaseNS, "logs", "-l", "app.kubernetes.io/instance=podexit", "--all-containers",
		"--tail=60", "--prefix")
	// A container killed by its probe has its failure in the previous run.
	diagnoseStep("-n", releaseNS, "logs", "-l", "app.kubernetes.io/instance=podexit", "--all-containers",
		"--previous", "--ignore-errors", "--tail=60", "--prefix")
}

// diagnoseGatewayNetwork prints the routes, rules, reverse path filters, counters and the
// nft table in the network namespace of the gateway pod, read through its wireguard
// container of the vpn mode case.
func diagnoseGatewayNetwork() {
	diagnoseStep("-n", releaseNS, "exec", "deploy/podexit-gateway", "-c", "wireguard", "--", "sh", "-c",
		"ip -4 rule; ip -4 route show table all; ip -s link show eth0; "+
			"sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter net.ipv4.conf.eth0.rp_filter; "+
			"nft list ruleset 2>&1 | head -150")
}

// diagnosePods prints what explains a routed pod that fails: its description with the
// events, the logs of the client sidecar (current and previous run), the gateway and
// the controller. selector is a pod name or "-l", "label=value". It must run before
// the pod is deleted.
func diagnosePods(ns string, selector ...string) {
	fmt.Fprintf(os.Stderr, "e2e: diagnostics for %s in %s\n", strings.Join(selector, " "), ns)
	diagnoseStep(append([]string{"-n", ns, "describe", "pod"}, selector...)...)
	diagnoseStep(append([]string{"-n", ns, "logs"}, append(selector, "-c", "podexit-client", "--tail=200", "--prefix")...)...)
	diagnoseStep(append([]string{"-n", ns, "logs"}, append(selector, "-c", "podexit-client", "--previous", "--tail=200", "--prefix")...)...)
	diagnoseControl()
}

// diagnoseOnFailure registers a cleanup that prints diagnosePods when the test has
// failed. Cleanups run last in first out, so call it after the cleanup that deletes the
// pods.
func diagnoseOnFailure(t *testing.T, ns string, selector ...string) {
	t.Helper()
	t.Cleanup(func() {
		if t.Failed() {
			diagnosePods(ns, selector...)
		}
	})
}

func diagnoseStep(args ...string) {
	fmt.Fprintf(os.Stderr, "e2e: kubectl %s\n", strings.Join(args, " "))
	_ = stream(exec.Command("kubectl", append([]string{"--context", kubeCtx}, args...)...))
}

// pollUntil retries cond every two seconds. It reports the last error on timeout.
func pollUntil(t *testing.T, timeout time.Duration, what string, cond func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := cond()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %s: %v", what, err)
		}
		time.Sleep(2 * time.Second)
	}
}

// run returns trimmed stdout. The error carries stderr.
func run(name string, args ...string) (string, error) {
	var stderr strings.Builder
	cmd := exec.Command(name, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, stderr.String())
	}
	return strings.TrimSpace(string(out)), nil
}

// stream runs a long setup step with its output visible.
func stream(cmd *exec.Cmd) error {
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	return cmd.Run()
}
