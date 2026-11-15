// SPDX-License-Identifier: GPL-3.0-only

// Package exit watches the exit interface of the gateway by netlink and reports
// per family whether traffic can leave through it. In vpn mode the exit is the
// interface of the VPN client container, which comes and goes on its own, in
// direct mode it is eth0.
//
// The state is read from the kernel again on every change, never patched from
// the events, so a missed event only delays it. A change goes out on a channel
// and logs one line per family and transition.
package exit

import (
	"fmt"
	"net/netip"

	"github.com/Ruakij/podexit/internal/addr"
)

// DirectInterface is the exit interface in direct mode.
const DirectInterface = "eth0"

// FamilyState is what the exit interface offers for one family.
type FamilyState struct {
	// HasAddr is set when the interface has a usable address of the family:
	// not link-local, not loopback, not tentative.
	HasAddr bool
	// HasDefault is set when a unicast default route of the family in any table
	// leaves through the interface. A VPN client keeps its default route in a
	// table of its own.
	HasDefault bool
}

// State is the exit as seen in one snapshot.
type State struct {
	// Interface is the name of the exit interface.
	Interface string
	// Exists is set when the interface is there and Up when it is administratively
	// and operationally up.
	Exists, Up bool
	// MTU is the interface MTU, 0 when it does not exist.
	MTU int
	// DisableIPv6 is set when the sysctl disable_ipv6 is on for all interfaces or
	// the exit interface in the watched namespace, or when the kernel has no IPv6.
	DisableIPv6 bool
	IPv4, IPv6  FamilyState
}

func (s State) family(f addr.Family) FamilyState {
	if f == addr.IPv6 {
		return s.IPv6
	}
	return s.IPv4
}

// Usable reports whether traffic of family f can leave through the exit: the
// interface is up and has an address and a default route of f, and for IPv6
// disable_ipv6 is off.
func (s State) Usable(f addr.Family) bool { return s.Reason(f) == "" }

// Reason returns why family f is unusable, empty when it is usable. It is the
// text of the warning line.
func (s State) Reason(f addr.Family) string {
	switch fs := s.family(f); {
	case f == addr.IPv6 && s.DisableIPv6:
		return "disable_ipv6 is set in the network namespace"
	case !s.Exists:
		return fmt.Sprintf("exit %s does not exist", s.Interface)
	case !s.Up:
		return fmt.Sprintf("exit %s is down", s.Interface)
	case !fs.HasAddr:
		return fmt.Sprintf("exit %s has no %s address", s.Interface, familyName(f))
	case !fs.HasDefault:
		return fmt.Sprintf("exit %s has no %s default route", s.Interface, familyName(f))
	}
	return ""
}

func familyName(f addr.Family) string {
	if f == addr.IPv6 {
		return "IPv6"
	}
	return "IPv4"
}

// Event reports a change of the state. Old is the state before the change.
type Event struct {
	Old, New State
}

// Config configures a Watcher.
type Config struct {
	// Interface is the exit interface: the VPN interface in vpn mode,
	// DirectInterface in direct mode.
	Interface string
	// Families are the inner families the gateway routes. Only these are logged,
	// so IPv6 that is off on purpose is never a warning. Both when empty.
	Families []addr.Family
}

// logLine is one message of a transition.
type logLine struct {
	warn bool
	text string
}

// transitions returns the log lines for the step from prev to cur. A nil prev
// is the first snapshot, which reports only what is unavailable. A family logs
// when its usability changes, or when it stays unusable for another reason, so
// the line names the current cause.
func transitions(prev *State, cur State, families []addr.Family) []logLine {
	if len(families) == 0 {
		families = addr.Families
	}
	monitored := map[addr.Family]bool{}
	for _, f := range families {
		monitored[f] = true
	}
	var out []logLine
	for _, f := range addr.Families {
		if !monitored[f] {
			continue
		}
		reason := cur.Reason(f)
		var was string
		if prev != nil {
			was = prev.Reason(f)
		}
		switch {
		case reason == "" && prev != nil && was != "":
			out = append(out, logLine{false, fmt.Sprintf("%s available: exit %s has an %s address and default route", familyName(f), cur.Interface, familyName(f))})
		case reason != "" && (prev == nil || reason != was):
			text := fmt.Sprintf("%s unavailable: %s", familyName(f), reason)
			other := addr.IPv4
			if f == addr.IPv4 {
				other = addr.IPv6
			}
			if monitored[other] && cur.Usable(other) {
				text += fmt.Sprintf(", running %s only", familyName(other))
			}
			out = append(out, logLine{true, text})
		}
	}
	return out
}

// usableAddr reports whether a counts as an address of the exit that traffic can
// leave from.
func usableAddr(a netip.Addr) bool {
	return a.IsValid() && !a.IsLinkLocalUnicast() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast()
}
