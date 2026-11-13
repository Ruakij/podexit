// SPDX-License-Identifier: GPL-3.0-only

// Package iptun implements the tunnel drivers fou, gue and ipip: one IP tunnel
// device per peer, built with netlink and without an ip binary.
//
// The inner IPv4 packets go through an ipip device, the inner IPv6 packets through
// a sit device (outer IPv4) or an ip6tnl device (outer IPv6). The devices have fixed
// local and remote addresses, the pod IPs, so the kernel drops tunnel packets from
// any other source. The package builds on Linux only.
package iptun
