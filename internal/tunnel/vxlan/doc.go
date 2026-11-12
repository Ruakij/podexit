// SPDX-License-Identifier: GPL-3.0-only

// Package vxlan implements the vxlan tunnel driver: one L2 device for all peers.
//
// The device does not learn and does not flood. Every peer is a static forwarding
// entry (MAC to pod IP) and a permanent neighbour entry per tunnel address, so the
// device never sends ARP or neighbour discovery and an unknown MAC is dropped. The
// MAC is a function of the tunnel address, so both sides compute it. The package
// builds on Linux only.
package vxlan
