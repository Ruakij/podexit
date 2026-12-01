// SPDX-License-Identifier: GPL-3.0-only

package nft

import (
	"net/netip"

	"github.com/Ruakij/podexit/internal/addr"
	"github.com/Ruakij/podexit/internal/annot"
	"github.com/Ruakij/podexit/internal/tunnel"
)

// DefaultPodInterface is the pod network interface when a spec leaves it empty.
const DefaultPodInterface = "eth0"

// ReplyMark is the bit of the packet and conntrack mark that the client and the
// vpn gateway use for the answers of connections arriving on the pod interface. The kernel clears the
// packet mark when a packet leaves the pod namespace, and the rules touch this bit
// only, so the marks of a CNI plugin (Cilium 0x0f00 and the identity in the upper
// 16 bits) never meet it.
const ReplyMark uint32 = 0x01000000

// GatewaySpec is the wanted state of the gateway table. The caller derives it from
// the flags, the pod watch and the exit watch, and applies it whole on every
// change.
type GatewaySpec struct {
	// Exit is config.ExitVPN or config.ExitDirect.
	Exit string
	// PodInterface is the pod network interface, DefaultPodInterface if empty.
	PodInterface string
	// ExitInterface is the VPN interface in vpn mode. Direct mode has none: the
	// pod interface is the exit.
	ExitInterface string
	// VPNEndpoints and VPNPorts are the only destinations reachable outside the
	// VPN in vpn mode. Both empty blocks all egress outside the VPN.
	VPNEndpoints []netip.Addr
	VPNPorts     []uint16
	// LocalCIDRs are reached over the pod interface instead of the exit. The routed
	// pods may reach them, and the gateway itself.
	LocalCIDRs []netip.Prefix
	// OwnEgress are the destinations the gateway process itself reaches over the pod
	// interface in vpn mode, the cluster DNS and the API server. The routed pods do
	// not reach them through the tunnel, unlike LocalCIDRs.
	OwnEgress []netip.Prefix

	// Driver is the tunnel driver name.
	Driver string
	// OuterFamily is the family of the pod IPs, the outer packets of the tunnel.
	OuterFamily addr.Family
	// TunnelPorts are the UDP ports of the driver, from tunnel.Driver.Ports. The
	// ipip driver has none and uses IP protocols 4 and 41.
	TunnelPorts []tunnel.Port
	// VXLANDevice is the one device of the vxlan driver. The L3 drivers have a
	// device per peer, named in Peers.
	VXLANDevice string
	// TunnelPrefixes are the tunnel prefixes of both families, the source of NAT.
	TunnelPrefixes []netip.Prefix
	// GatewayAddrs are the gateway tunnel addresses, where the tunnel clients reach
	// the DNS forwarder.
	GatewayAddrs []netip.Addr

	ControlPort uint16
	HealthPort  uint16
	// ReplyMark is the bit of the packet and conntrack mark that sends the answers
	// of connections arriving on the pod interface back over it, vpn mode only. The
	// VPN owns the default route there, so the answers to kubelet probes and
	// control port polls would otherwise enter the VPN. Zero switches it off.
	ReplyMark uint32
	// DNSPort is the port of the DNS forwarder on the gateway tunnel addresses.
	// Port 53 is redirected there. Zero switches DNS off.
	DNSPort uint16

	// Peers are the pods with a tunnel. Only they may send tunnel packets.
	Peers []Peer
	// Forwards are inbound ports from the exit interface, vpn mode only.
	Forwards []Forward
	// PeerTraffic is the pod to pod traffic allowed through the tunnel.
	PeerTraffic PeerTraffic

	// IPv6Available is false while the exit has no IPv6. The gateway then rejects
	// IPv6 from the tunnel with admin-prohibited.
	IPv6Available bool
	// NAT is config.NATMasquerade, config.NATSNAT or config.NATNone.
	NAT string
	// SNATIPv4 and SNATIPv6 are the sources of config.NATSNAT, per family.
	SNATIPv4, SNATIPv6 netip.Addr
	// MSSClamp lowers the MSS of TCP SYN packets into and out of the tunnel to the
	// route MTU.
	MSSClamp bool
}

// Peer is one pod with a tunnel to the gateway.
type Peer struct {
	// PodIP is the outer address of the tunnel, of family GatewaySpec.OuterFamily.
	PodIP netip.Addr
	// IPv4 and IPv6 are the tunnel addresses. The zero Addr means the family is not
	// routed for this pod.
	IPv4, IPv6 netip.Addr
	// Device4 and Device6 are the gateway devices of the peer by inner family. One
	// device may serve both. They are empty for the vxlan driver.
	Device4, Device6 string
}

// Forward is one inbound port from the exit interface to the tunnel address of a
// pod.
type Forward struct {
	// Proto is "tcp" or "udp".
	Proto  string
	Port   uint16
	Family addr.Family
	// Target is the tunnel address of the pod, of the given family.
	Target netip.Addr
}

// PeerTraffic is what the gateway lets pass from one tunnel into another.
type PeerTraffic struct {
	// Groups hold the pods of one workload, namespace or the whole gateway.
	Groups []PeerGroup
	// Pairs are explicit address pairs, for the entries of a peers annotation.
	Pairs []PeerPair
}

// PeerGroup is a set of pods that reach each receiver of the same group.
type PeerGroup struct {
	// Scope is annot.ScopeWorkload, annot.ScopeNamespace or annot.ScopeCluster.
	Scope annot.Scope
	// Name tells groups of one scope apart, such as "vpn/StatefulSet/sonarr".
	Name string
	// Members are the tunnel addresses of the pods in the group.
	Members []netip.Addr
	// Receivers are the tunnel addresses of the members whose scope is Scope. They
	// accept new connections from every member.
	Receivers []netip.Addr
}

// PeerPair allows new connections from one tunnel address to another.
type PeerPair struct{ From, To netip.Addr }

// ClientSpec is the wanted state of the client table, the leak lock.
type ClientSpec struct {
	// PodInterface is the pod network interface, DefaultPodInterface if empty.
	PodInterface string
	// GatewayIPs are the gateway pod IPs named by the config poll. They are open
	// for the tunnel ports and protocols and nothing else. Empty before the first
	// poll.
	GatewayIPs []netip.Addr
	// TunnelPorts are the UDP ports of the tunnel driver on the gateway pod IP.
	TunnelPorts []uint16
	// TunnelProtocols are IP protocols of the driver (ipip: 4 and 41).
	TunnelProtocols []uint8
	// ClusterCIDRs are the pod and service networks reached over the pod interface.
	// They include the cluster IPs of the gateway Service, so the config poll needs
	// no rule of its own.
	ClusterCIDRs []netip.Prefix
	// TunnelDevices are the names of the tunnel devices, open for all traffic.
	TunnelDevices []string
	// ReplyMark is the bit of the packet and conntrack mark that sends the answers
	// of connections arriving on the pod interface back over it. The ip rule that
	// routes the marked packets is the route package's. Zero adds no marking.
	ReplyMark uint32
}
