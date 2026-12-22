// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ruakij/podexit/internal/config"
)

func testEnv(vars map[string]string) (env, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return env{
		lookup: func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
		stdout: &out,
		stderr: &errOut,
	}, &out, &errOut
}

var validClient = []string{"-gateway-ips=10.43.0.5", "-wire-digest=0123456789abcdef", "-local-cidrs=10.0.0.0/8", "-pod-cidr-ipv4=10.42.0.0/16"}

// stubClientLoop replaces the sidecar loop and returns where it leaves its config.
func stubClientLoop(t *testing.T) **config.ResolvedClient {
	t.Helper()
	var got *config.ResolvedClient
	old := runClientLoop
	t.Cleanup(func() { runClientLoop = old })
	runClientLoop = func(_ context.Context, r *config.ResolvedClient) error {
		got = r
		return errors.New("client loop ran")
	}
	return &got
}

func TestClientLoopGetsConfigAndVersion(t *testing.T) {
	got := stubClientLoop(t)
	e, _, errOut := testEnv(nil)
	if code := run(context.Background(), append([]string{"client"}, validClient...), e); code != exitError {
		t.Fatalf("exit code = %d\nstderr: %s", code, errOut)
	}
	if *got == nil || (*got).Version != version || len((*got).GatewayIPs) != 1 {
		t.Errorf("the loop got %+v", *got)
	}
}

// A Service named gue or vxlan makes Kubernetes set GUE_PORT or VXLAN_PORT in the
// pods of its namespace, the sidecar included.
func TestServiceLinksDoNotOverrideOrFailFlags(t *testing.T) {
	got := stubClientLoop(t)
	e, _, errOut := testEnv(map[string]string{"GUE_PORT": "tcp://10.43.0.7:80", "VXLAN_PORT": "tcp://10.43.0.8:80"})
	args := append([]string{"client", "-gue-port=6081", "--vxlan-port", "4790"}, validClient...)
	if code := run(context.Background(), args, e); code != exitError {
		t.Fatalf("exit code = %d\nstderr: %s", code, errOut)
	}
	if *got == nil || (*got).Flags.GUEPort != 6081 || (*got).Flags.VXLANPort != 4790 {
		t.Errorf("the loop got %+v", *got)
	}
}

func TestRun(t *testing.T) {
	stubClientLoop(t)
	tests := []struct {
		name     string
		args     []string
		vars     map[string]string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{name: "no command", wantCode: exitUsage, wantErr: "usage: podexit"},
		{name: "unknown command", args: []string{"frobnicate"}, wantCode: exitUsage, wantErr: `unknown command "frobnicate"`},
		{name: "help", args: []string{"help"}, wantCode: exitOK, wantOut: "gateway-sysctl"},
		{name: "version", args: []string{"version"}, wantCode: exitOK, wantOut: "podexit dev"},
		{name: "version with argument", args: []string{"version", "x"}, wantCode: exitUsage, wantErr: `unexpected argument "x"`},
		{name: "subcommand help", args: []string{"client", "-h"}, wantCode: exitOK, wantErr: "-gateway-ips"},
		{name: "unknown flag", args: []string{"client", "-nope"}, wantCode: exitUsage, wantErr: "flag provided but not defined"},
		{name: "client config error", args: []string{"client"}, wantCode: exitUsage, wantErr: "-gateway-ips is required"},
		{name: "client runs", args: append([]string{"client"}, validClient...), wantCode: exitError, wantErr: "client loop ran"},
		{name: "client from env", args: []string{"client"}, vars: map[string]string{
			"GATEWAY_IPS": "10.43.0.5", "WIRE_DIGEST": "0123456789abcdef", "POD_CIDR_IPV4": "10.42.0.0/16", "LOCAL_CIDRS": "10.0.0.0/8",
		}, wantCode: exitError, wantErr: "client loop ran"},
		{name: "invalid env", args: []string{"client"}, vars: map[string]string{"TUNNEL_MTU": "x"}, wantCode: exitUsage, wantErr: "invalid $TUNNEL_MTU"},
		{name: "probe needs nothing else", args: []string{"client", "-probe"}, wantCode: exitError, wantErr: "has not built its tunnel yet"},
		{name: "gateway config errors", args: []string{"gateway", "-exit=x"}, wantCode: exitUsage, wantErr: `-exit "x"`},
		{name: "controller config errors", args: []string{"controller"}, wantCode: exitUsage, wantErr: "-image is required"},
		{name: "verbosity", args: []string{"client", "-probe", "-v=4"}, wantCode: exitError, wantErr: "has not built its tunnel yet"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, out, errOut := testEnv(tt.vars)
			if code := run(context.Background(), tt.args, e); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", code, tt.wantCode, errOut)
			}
			if !strings.Contains(out.String(), tt.wantOut) {
				t.Errorf("stdout = %q, want %q", out, tt.wantOut)
			}
			if !strings.Contains(errOut.String(), tt.wantErr) {
				t.Errorf("stderr = %q, want %q", errOut, tt.wantErr)
			}
		})
	}
}

func TestControllerStopsWithContext(t *testing.T) {
	free := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().String()
	}
	// The startup overlap check lists the nodes and the ServiceCIDRs of this API server.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := "NodeList"
		version := "v1"
		if strings.HasSuffix(r.URL.Path, "/servicecidrs") {
			kind, version = "ServiceCIDRList", "networking.k8s.io/v1"
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"kind":%q,"apiVersion":%q,"items":[]}`, kind, version)
	}))
	defer api.Close()
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	cfg := fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster: {server: %q}\ncontexts:\n- name: x\n  context: {cluster: c, user: u}\ncurrent-context: x\nusers:\n- name: u\n  user: {}\n", api.URL)
	if err := os.WriteFile(kubeconfig, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e, _, errOut := testEnv(nil)
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{
			"controller", "-gateway-service=gw.vpn.svc.cluster.local", "-evict-stale=false", "-local-cidrs=10.0.0.0/8",
			"-api-server-cidrs=10.43.0.1/32", "-kubeconfig=" + kubeconfig,
			"-routed-namespaces=vpn", "-pod-cidr-ipv4=10.42.0.0/16", "-image=example.com/podexit:1",
			"-tls-dir=" + t.TempDir(), "-listen=" + free(), "-health-listen=" + free(),
		}, e)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("exit code = %d: %s", code, errOut)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the controller ignores the cancelled context")
	}
}

func TestEverySubcommandIsDispatched(t *testing.T) {
	for _, c := range subcommands() {
		e, _, errOut := testEnv(nil)
		if code := run(context.Background(), []string{c.name, "-h"}, e); code != exitOK {
			t.Errorf("%s -h exits %d: %s", c.name, code, errOut)
		}
	}
}

func TestGatewaySysctl(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"proc/sys/net/ipv4/ip_forward", "proc/sys/net/ipv6/conf/all/forwarding"} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })

	e, _, errOut := testEnv(nil)
	if code := run(context.Background(), []string{"gateway-sysctl"}, e); code != exitOK {
		t.Fatalf("exit code = %d: %s", code, errOut)
	}
	for _, rel := range []string{"proc/sys/net/ipv4/ip_forward", "proc/sys/net/ipv6/conf/all/forwarding"} {
		if b, _ := os.ReadFile(filepath.Join(root, rel)); strings.TrimSpace(string(b)) != "1" {
			t.Errorf("%s = %q", rel, b)
		}
	}

	// A missing IPv4 file fails the run.
	procRoot = t.TempDir()
	if code := run(context.Background(), []string{"gateway-sysctl"}, e); code != exitError {
		t.Errorf("missing sysctl tree: exit code = %d, want %d", code, exitError)
	}
}

func TestGatewaySysctlNameservers(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"proc/sys/net/ipv4/ip_forward", "proc/sys/net/ipv6/conf/all/forwarding"} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })

	dir := t.TempDir()
	resolvConf := filepath.Join(dir, "resolv.conf")
	out := filepath.Join(dir, "nameservers")
	args := []string{"gateway-sysctl", "-resolv-conf=" + resolvConf, "-nameservers-file=" + out}
	e, _, errOut := testEnv(nil)

	if err := os.WriteFile(resolvConf, []byte("search x\nnameserver 10.43.0.10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run(context.Background(), args, e); code != exitOK {
		t.Fatalf("exit code = %d: %s", code, errOut)
	}
	if b, _ := os.ReadFile(out); string(b) != "10.43.0.10\n" {
		t.Errorf("nameservers = %q", b)
	}

	// A loopback resolver fails the init container, so the pod does not start.
	if err := os.WriteFile(resolvConf, []byte("nameserver 127.0.0.11\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run(context.Background(), args, e); code != exitError {
		t.Errorf("loopback resolver: exit code = %d, want %d", code, exitError)
	}
}
