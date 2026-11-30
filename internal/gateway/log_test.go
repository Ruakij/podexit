// SPDX-License-Identifier: GPL-3.0-only

package gateway

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/nft"
)

// captureLog returns what klog writes until the test ends.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	klog.LogToStderr(false)
	klog.SetOutputBySeverity("INFO", &buf)
	t.Cleanup(func() {
		klog.Flush()
		klog.SetOutputBySeverity("INFO", nil)
		klog.LogToStderr(true)
	})
	return &buf
}

func logLines(buf *bytes.Buffer) []string {
	klog.Flush()
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		// Drop the header up to the source location.
		if i := strings.Index(l, "] "); i >= 0 {
			l = l[:1] + " " + l[i+2:]
		}
		out = append(out, l)
	}
	buf.Reset()
	return out
}

func TestNoteLogsEachFamilyTransitionOnce(t *testing.T) {
	buf := captureLog(t)
	a := &Agent{prevAvail: map[addr.Family]string{}, everAvail: map[addr.Family]bool{}}
	steps := []struct {
		reason string
		exit   bool
		want   []string
	}{
		{"exit wg0 does not exist", true, []string{`I "family waits for the exit" family="ipv4" reason="exit wg0 does not exist"`}},
		{"exit wg0 does not exist", true, nil},
		{"", true, []string{`I "family is available in the tunnel" family="ipv4"`}},
		{"", true, nil},
		{"exit wg0 is down", true, []string{`W "family is withdrawn from the tunnel" family="ipv4" reason="exit wg0 is down"`}},
		{"", true, []string{`I "family is available in the tunnel again" family="ipv4"`}},
	}
	for i, s := range steps {
		a.note(addr.IPv4, s.reason, s.exit)
		got := logLines(buf)
		if strings.Join(got, "\n") != strings.Join(s.want, "\n") {
			t.Errorf("step %d: got %q, want %q", i, got, s.want)
		}
	}
}

func TestReportForwardsLogsEachChangeOnce(t *testing.T) {
	buf := captureLog(t)
	a := &Agent{forwarded: map[string]forwardState{}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "media", Name: "qbit", UID: "u1"}}
	p := &Peer{Pod: pod, Key: "media/qbit", IPv4: netip.MustParseAddr("100.64.0.2")}
	fw := func(proto string, port uint16) nft.Forward {
		return nft.Forward{Proto: proto, Port: port, Family: addr.IPv4, Target: p.IPv4}
	}
	steps := []struct {
		peers []*Peer
		fws   []nft.Forward
		want  []string
	}{
		{[]*Peer{p}, []nft.Forward{fw("tcp", 6517), fw("udp", 6517)},
			[]string{`I "port forward set up" pod="media/qbit" ports="tcp/6517,udp/6517" families="ipv4"`}},
		{[]*Peer{p}, []nft.Forward{fw("tcp", 6517), fw("udp", 6517)}, nil},
		{[]*Peer{p}, []nft.Forward{fw("tcp", 6517)},
			[]string{`I "port forward updated" pod="media/qbit" ports="tcp/6517" families="ipv4" before="tcp/6517,udp/6517"`}},
		{nil, nil, []string{`I "port forward removed" pod="media/qbit" ports="tcp/6517" families="ipv4"`}},
		{nil, nil, nil},
	}
	for i, s := range steps {
		a.reportForwards(s.peers, s.fws)
		got := logLines(buf)
		if strings.Join(got, "\n") != strings.Join(s.want, "\n") {
			t.Errorf("step %d: got %q, want %q", i, got, s.want)
		}
	}
}

func TestReportWarnsOnRefusedForward(t *testing.T) {
	buf := captureLog(t)
	a := &Agent{reported: map[problemKey]string{}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "media", Name: "b", UID: "u2"}}
	probs := []Problem{{pod, "PortCollision", "port tcp/6517 (ipv4) is already forwarded to the older pod media/a"}}
	a.report(probs)
	want := `W "port forward refused" pod="media/b" reason="PortCollision" message="port tcp/6517 (ipv4) is already forwarded to the older pod media/a"`
	if got := logLines(buf); len(got) != 1 || got[0] != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	a.report(probs)
	if got := logLines(buf); len(got) != 0 {
		t.Fatalf("a repeated finding logs again: %q", got)
	}
}
