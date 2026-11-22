//go:build e2e

// SPDX-License-Identifier: GPL-3.0-only

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	releaseNS = "podexit"
	routedNS  = "routed"
	worldNS   = "world"
	image     = "podexit"
	toolsImg  = "podexit-e2e-tools"
	kindNode  = "kindest/node:v1.37.0"
	ciliumVer = "1.20.5"
	certMgr   = "v1.21.3"
	repoRoot  = "../.."
	podCIDR   = "10.244.0.0/16"
	svcCIDR   = "10.96.0.0/16"
)

var (
	cluster = envOr("E2E_CLUSTER", "podexit-e2e")
	driver  = envOr("E2E_DRIVER", "fou")
	kubeCtx = "kind-" + cluster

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
	if code != 0 {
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
	fmt.Fprintf(os.Stderr, "e2e: driver %s, cluster %s\n", driver, cluster)
	if out, _ := run("kind", "get", "clusters"); !slices.Contains(strings.Fields(out), cluster) {
		if err := stream(exec.Command("kind", "create", "cluster", "--name", cluster, "--image", kindNode,
			"--config", "kind.yaml")); err != nil {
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

// installCluster installs Cilium and cert-manager. Cilium gets policyCIDRMatchMode=nodes,
// or an ipBlock egress rule to the API server node would not match a node address.
func installCluster() error {
	steps := [][]string{
		{"upgrade", "--install", "cilium", "cilium", "--repo", "https://helm.cilium.io", "--version", ciliumVer,
			"-n", "kube-system", "--wait", "--timeout", "8m",
			"--set", "ipam.mode=kubernetes",
			"--set", "policyCIDRMatchMode=nodes",
			"--set", "routingMode=native",
			"--set", "ipv4NativeRoutingCIDR=" + podCIDR,
			"--set", "autoDirectNodeRoutes=true",
			"--set", "kubeProxyReplacement=false",
			"--set", "operator.replicas=1"},
		{"upgrade", "--install", "cert-manager", "cert-manager", "--repo", "https://charts.jetstack.io", "--version", certMgr,
			"-n", "cert-manager", "--create-namespace", "--wait", "--timeout", "5m",
			"--set", "crds.enabled=true"},
	}
	for _, s := range steps {
		if err := stream(exec.Command("helm", append([]string{"--kube-context", kubeCtx}, s...)...)); err != nil {
			return err
		}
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
// address of the request. It sits outside every local CIDR, so routed pods reach it
// only through the gateway.
func startEcho() error {
	echoName = cluster + "-echo"
	_, _ = run("docker", "rm", "-f", echoName)
	script := `mkdir -p /www/cgi-bin && printf '#!/bin/sh\necho Content-type: text/plain\necho\necho $REMOTE_ADDR\n' > /www/cgi-bin/ip && chmod +x /www/cgi-bin/ip && exec httpd -f -p 8080 -h /www`
	if _, err := run("docker", "run", "-d", "--name", echoName, "--network", "kind", "--entrypoint", "sh",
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
	baseSets = []string{
		"--set", "routedNamespaces={" + routedNS + "}",
		"--set", "cluster.podCIDRIPv4=" + podCIDR,
		"--set", "cluster.serviceCIDRs={" + svcCIDR + "}",
		"--set", "cluster.localCIDRs={" + podCIDR + "," + svcCIDR + "}",
		"--set", "cluster.dnsServers={" + dns + "}",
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
		"--set", "exit.mode=direct", "--set", "dns.upstream=1.1.1.1",
		"--set", "tunnel.ipv6=", "--set", "tunnel.driver=" + driver,
		"--set", "evict.interval=5s",
		"--set", `gateway.nodeSelector.kubernetes\.io/hostname=` + gwNode,
	}
	args = append(append(args, baseSets...), extra...)
	return stream(exec.Command("helm", args...))
}

func diagnose() {
	for _, args := range [][]string{
		{"get", "pods", "-A", "-o", "wide"},
		{"-n", routedNS, "get", "events", "--sort-by=.lastTimestamp"},
		{"-n", releaseNS, "get", "events", "--sort-by=.lastTimestamp"},
		{"-n", releaseNS, "logs", "-l", "app.kubernetes.io/instance=podexit", "--all-containers", "--tail=60", "--prefix"},
		{"-n", routedNS, "logs", "-l", "e2e=client", "-c", "podexit-client", "--tail=40", "--prefix"},
		{"-n", "kube-system", "exec", "ds/cilium", "--", "cilium-dbg", "status", "--brief"},
	} {
		_ = stream(exec.Command("kubectl", append([]string{"--context", kubeCtx}, args...)...))
	}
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
