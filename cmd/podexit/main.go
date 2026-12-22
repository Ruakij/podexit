// SPDX-License-Identifier: GPL-3.0-only

// Command podexit routes the pods of chosen namespaces through a gateway pod. The
// first argument selects the role: controller and gateway run as Deployments, client
// runs as the native sidecar of every routed pod.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/client"
	"github.com/Ruakij/podexit/internal/config"
	"github.com/Ruakij/podexit/internal/controller"
	"github.com/Ruakij/podexit/internal/gateway"
	"github.com/Ruakij/podexit/internal/resolv"
	"github.com/Ruakij/podexit/internal/sysctl"
)

var (
	// Set by the build process.
	version = "dev"
)

// Exit codes: 2 is a usage or configuration error, 1 a failure while running.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// defaultVerbosity is the klog level when -v is not given.
const defaultVerbosity = "2"

// defaultResolvConf is the resolv.conf that gateway-sysctl copies the nameservers from.
const defaultResolvConf = "/etc/resolv.conf"

// procRoot is where gateway-sysctl finds /proc. Tests point it at a temporary tree.
var procRoot = "/"

// runClientLoop is the sidecar loop. Tests replace it, since the real one locks
// the network namespace of the process.
var runClientLoop = client.Run

// env is the process environment and the output streams, replaced in tests.
type env struct {
	lookup         func(string) (string, bool)
	stdout, stderr io.Writer
}

type subcommand struct {
	name    string
	summary string
	run     func(ctx context.Context, e env, args []string) error
}

func subcommands() []subcommand {
	return []subcommand{
		{"controller", "controller: admission webhook that injects the client sidecar", runController},
		{"gateway", "gateway agent: tunnel, forwarding, firewall, DNS", runGateway},
		{"gateway-sysctl", "init container: enable packet forwarding in the gateway pod, keep its nameservers", runGatewaySysctl},
		{"client", "native sidecar of a routed pod: leak lock and tunnel", runClient},
		{"version", "print the version", runVersion},
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := run(ctx, os.Args[1:], env{lookup: os.LookupEnv, stdout: os.Stdout, stderr: os.Stderr})
	stop()
	klog.Flush()
	os.Exit(code)
}

// run dispatches on the first argument and returns the exit code.
func run(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		usage(e.stderr)
		return exitUsage
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "-h", "-help", "--help":
		usage(e.stdout)
		return exitOK
	}
	for _, c := range subcommands() {
		if c.name != name {
			continue
		}
		err := c.run(ctx, e, rest)
		var ue usageError
		switch {
		case err == nil, errors.Is(err, flag.ErrHelp):
			return exitOK
		case errors.As(err, &ue):
			fmt.Fprintf(e.stderr, "podexit %s: %v\n", name, err)
			return exitUsage
		default:
			fmt.Fprintf(e.stderr, "podexit %s: %v\n", name, err)
			return exitError
		}
	}
	fmt.Fprintf(e.stderr, "podexit: unknown command %q\n\n", name)
	usage(e.stderr)
	return exitUsage
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: podexit <command> [flags]")
	fmt.Fprintln(w)
	for _, c := range subcommands() {
		fmt.Fprintf(w, "  %-15s %s\n", c.name, c.summary)
	}
	fmt.Fprintln(w, "\nEvery flag has an environment variable: -tunnel-driver is $TUNNEL_DRIVER.")
	fmt.Fprintln(w, "Run podexit <command> -h for the flags of a command.")
}

// usageError marks a flag or configuration error.
type usageError struct{ err error }

func (u usageError) Error() string { return u.err.Error() }
func (u usageError) Unwrap() error { return u.err }

// newFlagSet returns the flag set of a subcommand with the klog verbosity flag.
func newFlagSet(name string, e env) *flag.FlagSet {
	fs := flag.NewFlagSet("podexit "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	addLogFlags(fs)
	return fs
}

// addLogFlags registers -v, the only klog flag.
func addLogFlags(fs *flag.FlagSet) {
	kfs := flag.NewFlagSet("klog", flag.ContinueOnError)
	klog.InitFlags(kfs)
	v := kfs.Lookup("v")
	_ = v.Value.Set(defaultVerbosity)
	fs.Var(v.Value, "v", "log verbosity, higher is more")
	fs.Lookup("v").DefValue = defaultVerbosity
}

// parse applies the environment, then the command line.
func parse(fs *flag.FlagSet, e env, args []string) error {
	if err := applyEnv(fs, unlessOnCommandLine(e.lookup, args)); err != nil {
		return usageError{err}
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Errorf("unexpected argument %q", fs.Arg(0))}
	}
	return nil
}

func runController(ctx context.Context, e env, args []string) error {
	var w config.Controller
	fs := newFlagSet("controller", e)
	w.Register(fs)
	if err := parse(fs, e, args); err != nil {
		return err
	}
	r, err := w.Resolve()
	if err != nil {
		return usageError{err}
	}
	r.Version = version
	return controller.Run(ctx, r)
}

func runGateway(ctx context.Context, e env, args []string) error {
	var g config.Gateway
	fs := newFlagSet("gateway", e)
	g.Register(fs)
	if err := parse(fs, e, args); err != nil {
		return err
	}
	r, err := g.Resolve()
	if err != nil {
		return usageError{err}
	}
	r.Version = version
	return gateway.Run(ctx, r)
}

func runClient(ctx context.Context, e env, args []string) error {
	var c config.Client
	fs := newFlagSet("client", e)
	c.Register(fs)
	if err := parse(fs, e, args); err != nil {
		return err
	}
	r, err := c.Resolve()
	if err != nil {
		return usageError{err}
	}
	if c.Probe {
		return client.Probe()
	}
	r.Version = version
	return runClientLoop(ctx, r)
}

func runGatewaySysctl(_ context.Context, e env, args []string) error {
	fs := newFlagSet("gateway-sysctl", e)
	var nameserversFile, resolvConf string
	fs.StringVar(&nameserversFile, "nameservers-file", "", "copy the nameservers of -resolv-conf to this file, one per line; fails on none or a loopback one. Run before any VPN client container rewrites resolv.conf.")
	fs.StringVar(&resolvConf, "resolv-conf", defaultResolvConf, "resolv.conf to copy the nameservers from")
	if err := parse(fs, e, args); err != nil {
		return err
	}
	if nameserversFile != "" {
		if err := resolv.Capture(resolvConf, nameserversFile); err != nil {
			return fmt.Errorf("capture nameservers: %w", err)
		}
		klog.V(2).InfoS("nameservers captured", "file", nameserversFile)
	}
	warnings, err := sysctl.EnableForwarding(procRoot)
	for _, w := range warnings {
		klog.Warning(w)
	}
	if err != nil {
		return err
	}
	klog.V(2).Info("packet forwarding enabled")
	return nil
}

func runVersion(_ context.Context, e env, args []string) error {
	fs := flag.NewFlagSet("podexit version", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	if err := parse(fs, e, args); err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, "podexit", version)
	return nil
}
