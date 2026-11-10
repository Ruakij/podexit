// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"flag"
	"reflect"
	"testing"
	"time"

	"github.com/Ruakij/podexit/internal/config"
)

func TestEnvName(t *testing.T) {
	if got := envName("tunnel-driver"); got != "TUNNEL_DRIVER" {
		t.Errorf("envName = %q", got)
	}
}

func TestApplyEnv(t *testing.T) {
	tests := []struct {
		name         string
		env          map[string]string
		args         []string
		wantDriver   string
		wantInterval time.Duration
		wantAllow    []string
		wantErr      bool
	}{
		{name: "defaults", wantDriver: "fou", wantInterval: 30 * time.Second},
		{name: "env", env: map[string]string{"TUNNEL_DRIVER": "gue", "EVICT_INTERVAL": "1m"}, wantDriver: "gue", wantInterval: time.Minute},
		{name: "flag wins over env", env: map[string]string{"EVICT_INTERVAL": "1m"}, args: []string{"-evict-interval=2m"}, wantDriver: "fou", wantInterval: 2 * time.Minute},
		{name: "invalid env", env: map[string]string{"EVICT_INTERVAL": "soon"}, wantErr: true},
		{
			name: "repeatable list from env", env: map[string]string{"FORWARD_ALLOW": "vpn/a=tcp/1,vpn/b=tcp/2"},
			wantDriver: "fou", wantInterval: 30 * time.Second, wantAllow: []string{"vpn/a=tcp/1", "vpn/b=tcp/2"},
		},
		{
			name: "repeatable list flag replaces env", env: map[string]string{"FORWARD_ALLOW": "vpn/a=tcp/1"},
			args:       []string{"-forward-allow=vpn/c=tcp/3", "-forward-allow=vpn/d=tcp/4"},
			wantDriver: "fou", wantInterval: 30 * time.Second, wantAllow: []string{"vpn/c=tcp/3", "vpn/d=tcp/4"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var g config.Gateway
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			g.Register(fs)
			err := applyEnv(fs, func(k string) (string, bool) { v, ok := tt.env[k]; return v, ok })
			if (err != nil) != tt.wantErr {
				t.Fatalf("applyEnv error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			if g.TunnelDriver != tt.wantDriver || g.EvictInterval != tt.wantInterval {
				t.Errorf("got %s %v, want %s %v", g.TunnelDriver, g.EvictInterval, tt.wantDriver, tt.wantInterval)
			}
			if !reflect.DeepEqual(g.ForwardAllow.Items, tt.wantAllow) {
				t.Errorf("forward-allow = %v, want %v", g.ForwardAllow.Items, tt.wantAllow)
			}
		})
	}
}

func TestApplyEnvNamesTheVariableInTheHelp(t *testing.T) {
	var g config.Gateway
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	g.Register(fs)
	if err := applyEnv(fs, func(string) (string, bool) { return "", false }); err != nil {
		t.Fatal(err)
	}
	if u := fs.Lookup("tunnel-driver").Usage; u == "" || u[len(u)-len(" [$TUNNEL_DRIVER]"):] != " [$TUNNEL_DRIVER]" {
		t.Errorf("usage = %q", u)
	}
}
