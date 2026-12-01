# <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg"><img src="docs/images/logo.svg" alt="podexit" height="64"></picture>

[![Helm](https://img.shields.io/badge/dynamic/yaml?url=https%3A%2F%2Fruakij.github.io%2Fpodexit%2Findex.yaml&query=%24.entries%5B%27podexit%27%5D%5B0%5D.version&label=Helm&logo=helm&color=0F1689&prefix=v)](#install)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-1.33%2B-326CE5?logo=kubernetes&logoColor=white)](#requirements)
[![CNI](https://img.shields.io/badge/CNI-cilium%2C%20calico%2C%20flannel%2C%20kube--router%2C%20kindnet-2E7D32)](#compatibility)
[![License](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)

**Routes the traffic of pods in selected Kubernetes namespaces through a gateway pod.
IPv4 and IPv6, with VPN support such as gluetun.**

A webhook adds a sidecar to every pod of the routed namespaces. The sidecar blocks all
traffic of the pod except the networks of `cluster.localCIDRs` and tunnels the rest to the
gateway. The gateway sends it out through a VPN container next to it, or through its own
network interface.

It has pods use a VPN service or the egress on a specific node.

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/diagram-dark.svg"><img src="docs/images/diagram.svg" alt="Pods in routed namespaces reach the internet only through the tunnel to the gateway and its VPN client"></picture></p>

## Contents
- [Features](#features)
- [Requirements](#requirements)
- [How it works](#how-it-works)
- [Install](#install)
- [Compatibility](#compatibility)
- [Tunnel drivers](#tunnel-drivers)
- [Configuration](#configuration)
- [Leak protection](#leak-protection)
- [Security](#security)
- [Development](#development)
- [License](#license)

## Features

- IPv4 and IPv6 support, including IPv6 NAT.
- Any VPN client container in the gateway pod, or no VPN at all.
- Four [tunnel drivers](#tunnel-drivers), to pick the one the CNI lets through.
- No traffic leaves a pod outside the tunnel, also while it starts or the gateway restarts.
- A NetworkPolicy and an admission policy as fallback protection.
- Port forwards, fixed tunnel addresses and pod to pod traffic per [annotation](docs/annotations.md).
- DNS names for routed pods: `<pod>.<namespace>.podexit.internal`.
- Automatic sidecar upgrade detection: pods with an old sidecar are replaced one at a time.

## Requirements

- Kubernetes 1.33+
- Linux nodes
- The kernel module of the [tunnel driver](#tunnel-drivers) on every node. `fou` is not
  loaded automatically: `modprobe fou`, or add it to `/etc/modules-load.d/` for boot.
- Linux 5.7 or newer in vpn mode with a `dns.upstream` that is not a loopback address (the
  default is the loopback resolver of the VPN client). The gateway binds the upstream
  sockets to the VPN interface, which older kernels allow only with `CAP_NET_RAW`.

## How it works

1. The webhook adds the `podexit-client` sidecar as the first container of each pod in a
   routed namespace.
2. The sidecar blocks all traffic of the pod except to the gateway pod, the replies to
   connections that arrive over `eth0` and `cluster.localCIDRs`, which is empty by default.
3. It builds the tunnel to the gateway. The pod starts only once the tunnel is up.
4. The gateway sets up one tunnel peer and its firewall rules per routed pod.
5. Traffic leaves through the VPN interface, or through the gateway `eth0` without a VPN
   container.
6. The controller replaces pods with an outdated sidecar, one at a time, within
   `evict.window` when set.

## Install

```sh
helm install podexit oci://ghcr.io/ruakij/charts/podexit -n podexit --create-namespace \
  --set 'routedNamespaces={vpn}' --set cluster.podCIDRIPv4=10.244.0.0/16
```

This routes the pods of namespace `vpn` through the gateway, which sends the traffic out
without a VPN. `cluster.podCIDRIPv4` is the IPv4 pod CIDR of the cluster. The Helm
repository `https://ruakij.github.io/podexit` works as well.

The routed pods reach nothing in the cluster or the LAN, only the internet through the
gateway. Probes and Services still work, since replies to connections that arrive over
`eth0` leave over `eth0`. `cluster.localCIDRs` lists the networks the pods reach directly.
A k3s cluster with its default networks and a node network of `192.168.1.0/24`:

```yaml
cluster:
  podCIDRIPv4: 10.42.0.0/16
  localCIDRs: [10.42.0.0/16, 10.43.0.0/16, 192.168.1.0/24]
```

An entry that covers the in-tunnel resolver of a VPN provider (10.64.0.1, 10.2.0.1,
172.16.0.1) or a LAN host sends that traffic around the VPN.

`cluster.localCIDRs` should list the local networks of the cluster. podexit also works with
it empty, with two catches. A routed pod that sets strict reverse path filtering
(`rp_filter=1`, not the default) drops connections that arrive over `eth0` from a source
outside its routes, so that source needs an entry. In vpn mode the gateway reads the
addresses of the API server once at startup, so a change of them needs a gateway restart,
unless `cluster.apiServerCIDRs` names them.

With the default `networkPolicy.clients`, the routed pods reach only the gateway, so each
entry of `cluster.localCIDRs` also needs an egress rule in the policy of the routed
namespaces. A separate NetworkPolicy does that, since policies add up.

The chart runs gluetun as the VPN client with `exit.vpn.gluetun`:

```yaml
routedNamespaces: [vpn]
cluster:
  podCIDRIPv4: 10.244.0.0/16
exit:
  vpn:
    gluetun:
      enabled: true
      env:
        VPN_SERVICE_PROVIDER: mullvad
        VPN_TYPE: wireguard
      envFrom:
        - secretRef: {name: gluetun}
```

The chart sets `VPN_INTERFACE` to `exit.vpn.interface`, switches the gluetun firewall off
with `FIREWALL_ENABLED_DISABLING_IT_SHOOTS_YOU_IN_YOUR_FOOT=off`, and adds `NET_ADMIN` and
the `/dev/net/tun` device. An entry of `env` with the same name replaces the chart entry.

The gateway NetworkPolicy has no egress to the internet, so the VPN client needs a rule for
its endpoint, or it fails to connect. NetworkPolicies add up, so a separate one that
selects the gateway pod does it without a copy of the default rules:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: podexit-vpn-endpoint
  namespace: podexit
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/instance: podexit
      app.kubernetes.io/component: gateway
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock: {cidr: 203.0.113.10/32}
      ports:
        - {protocol: UDP, port: 51820}
```

Another VPN client container goes into `gateway.extraContainers` instead of
`exit.vpn.gluetun`, with `NET_ADMIN` and the interface named in `exit.vpn.interface`.

The routed namespaces must exist before the install. The release namespace cannot be
routed.

## Compatibility

Tested with the e2e tests on Kubernetes 1.37 (kind 0.33.0), with Cilium 1.20.5, Calico
3.33.1, flannel 0.28.11 and kube-router 2.12.0, in direct mode and in vpn mode.

| | Cilium | Calico | flannel | kube-router | kindnet |
|---|---|---|---|---|---|
| `fou` | OK | OK | OK | OK | OK |
| `gue` | OK | OK | OK | OK | OK |
| `vxlan` | OK | OK (1) | OK | OK | OK |
| `ipip` | no (2) | no (2) | OK | OK | OK |
| NetworkPolicy fallback | OK (3) | OK | no (4) | OK | OK |

1. Calico drops UDP 4789 from pods. Set `tunnel.vxlan.port` to another port, 5558 is tested.
2. The CNI drops IP protocol 4 from pods.
3. Needs the Cilium value `policyCIDRMatchMode=nodes`. Cilium matches NetworkPolicy
   `ipBlock` rules against node addresses only with it, and the API server rule targets
   node addresses.
4. flannel does not enforce NetworkPolicy. The sidecar still blocks traffic outside the
   tunnel.

## Tunnel drivers

`tunnel.driver` sets how pods reach the gateway. The overhead per packet lowers the MTU
by as much.

| Driver | Overhead | Default ports | Kernel module |
|---|---|---|---|
| `fou` (default) | 28 bytes | UDP 5555, 5556 | `fou` |
| `gue` | 32 bytes | UDP 5557 | `fou` |
| `ipip` | 20 bytes | none | `ipip`, `sit` |
| `vxlan` | 50 bytes | UDP 4789 | `vxlan` |

The overhead counts IPv4 tunnel packets. On IPv6-only clusters (`tunnel.outerFamily=ipv6`)
the tunnel packets are IPv6, which adds 20 bytes and needs `fou6` or `ip6_tunnel`.

## Configuration

Value|Description|Default
-|-|-
`routedNamespaces` | Namespaces whose pods are routed, required | `[]`
`cluster.podCIDRIPv4` | IPv4 pod CIDR, required while `tunnel.ipv4` is set or `tunnel.outerFamily` is `ipv4`. A client takes the gateway pod IP of an IPv4 outer tunnel only from inside it | -
`cluster.podCIDRIPv6` | IPv6 pod CIDR, required while `tunnel.outerFamily` is `ipv6`. A client takes the gateway pod IP of an IPv6 outer tunnel only from inside it. Also used for reverse DNS of pod IPs | -
`cluster.serviceCIDRs` | Service CIDRs, for reverse DNS of service IPs | `[]`
`cluster.localCIDRs` | Networks the routed pods reach directly, outside the tunnel and the VPN. Empty reaches nothing in the cluster or the LAN | `[]`
`cluster.dnsServers` | Cluster DNS servers. Empty reads them from the gateway pod | `[]`
`cluster.apiServerCIDRs` | API server networks. Empty reads the ClusterIP and the endpoints of `default/kubernetes` at startup, and the NetworkPolicy allows ports 443 and 6443 to the private ranges and `cluster.localCIDRs` | `[]`
`exit.vpn.interface` | Interface of the VPN container | `tun0`
`exit.vpn.gluetun.*` | Gluetun as the VPN client: `enabled`, `image`, `env`, `envFrom`, `resources`, `volumeMounts` | disabled
`tunnel.driver` | `fou`, `gue`, `ipip` or `vxlan`, see [Tunnel drivers](#tunnel-drivers) | `fou`
`tunnel.ipv4`, `tunnel.ipv6` | Tunnel address ranges. Empty switches the family off | `198.18.0.0/15`, `fdd1:f776:87a9::/64`
`tunnel.outerFamily` | Family of the tunnel packets, `ipv4` or `ipv6` | `ipv4`
`tunnel.mtu` | MTU limit of the tunnel, 0 derives it | `0`
`dns.upstream` | DNS server for names outside the cluster. Empty uses the VPN container (`127.0.0.1:53`), or the cluster DNS without VPN | -
`dns.zone` | Zone of the pod names | `podexit.internal`
`nat` | `masquerade`, `none` or `snat:<ipv4>,<ipv6>` | `masquerade`
`peerTraffic` | Pod to pod traffic through the tunnel: `none`, `workload`, `namespace` or `cluster` | `none`
`forwardAllow` | Port forwards a ServiceAccount may request, `<ns>/<sa>=<proto>/<port>` | `[]`
`evict.enabled` | Replace pods with an outdated sidecar | `true`
`evict.window` | Time window in UTC for replacing pods whose old sidecar still works, e.g. `01:00-05:00`. Pods cut off by an incompatible change are replaced at any time. Empty allows any time | -
`guardPolicy.enabled` | Admission policy that blocks changes to podexit annotations and privileged ephemeral containers | `true`
`guardPolicy.requireSidecar` | Admission policy that rejects routed pods without the sidecar | `true`
`controller.denyPrivileged` | Reject routed pods with privileged containers or `NET_ADMIN` / `SYS_ADMIN` | `true`
`networkPolicy.enabled` | Render the NetworkPolicies | `true`
`networkPolicy.clients`, `networkPolicy.gateway`, `networkPolicy.controller` | NetworkPolicy specs of the routed pods (in every routed namespace), the gateway and the controller, rendered through `tpl`. A value replaces the default spec list by list, so a changed `egress` needs the default rules copied into it | -
`tls.existingSecret` | Secret with the webhook certificate. Empty lets the controller create one, see [docs/webhook-certificate.md](docs/webhook-certificate.md) | -
`tls.caBundle` | CA of `tls.existingSecret` | -
`gateway.extraContainers`, `gateway.extraInitContainers`, `gateway.extraVolumes` | VPN container and its volumes. A container here enables VPN mode | `[]`
`controller.*`, `gateway.*` | Resources, scheduling, annotations and labels | -

[values.yaml](charts/podexit/values.yaml) describes every value.

## Leak protection

The nftables rules of podexit and the NetworkPolicies keep traffic off the wrong path.
The nftables rules handle what depends on the routing inside a pod: which interface
traffic leaves through, forwarded and DNATed traffic, and the DNS redirect. They work
without knowing any address of the cluster. The NetworkPolicies limit which addresses a
pod may reach. They need the pod and service CIDRs and the VPN endpoint, which the
operator sets. They still hold when a pod is compromised, since the CNI enforces them
outside the pod.

| Traffic | Protected by | If something is missing |
|---|---|---|
| Routed pods to the internet | The forward chain of the gateway accepts forwards only out of the exit interface | Without a working VPN container the traffic has no way out, so nothing leaks |
| Routed pods to anything else | The nftables rules of the sidecar and `networkPolicy.clients` | A leak needs both to be bypassed |
| DNS of routed pods | The forwarder of the gateway binds its upstream sockets to the exit interface (`SO_BINDTODEVICE`). Queries for the cluster domains go to the cluster DNS over `eth0` | A query fails while the exit is down. It never leaves over `eth0` |
| The gateway pod itself (the VPN client checking its IP, its updater, the API calls of podexit) | `networkPolicy.gateway` has no internet egress by default | Without a rule for the VPN endpoint the VPN cannot connect, so it stays down |

The gap: if the CNI does not enforce NetworkPolicy, the VPN client itself can reach the
internet over `eth0` while the VPN is down. The traffic of routed pods is not affected.

The gluetun firewall stays off (`FIREWALL_ENABLED_DISABLING_IT_SHOOTS_YOU_IN_YOUR_FOOT=off`). It sets the FORWARD policy to DROP, which blocks the
tunnel and the forwarded traffic, and it needs the cluster CIDRs to let the cluster
traffic through. The forward chain of podexit and the NetworkPolicies cover what the
firewall would do.

## Security

- A routed pod reaches nothing in the cluster or the LAN over `eth0` unless
  `cluster.localCIDRs` lists it, so a compromised pod cannot probe them. In vpn mode the
  gateway itself still reaches the pod networks, the cluster DNS and the API server over
  `eth0`, and finds their addresses from the cluster. The controller refuses to start while
  a tunnel prefix overlaps a pod, service or node network, the API server, the cluster DNS
  or `cluster.localCIDRs`.
- The gateway needs the Pod Security level `privileged` in the release namespace. It sets
  sysctls and runs with `NET_ADMIN`.
- The sidecar runs as root with `NET_ADMIN`. Routed namespaces need the Pod Security level
  `privileged` where Pod Security is enforced.
- A container with `NET_RAW` can send raw packets past the sidecar firewall. Drop it in
  routed pods, or keep `networkPolicy.enabled` on with a CNI that enforces NetworkPolicy.

## Development

```sh
make test         # unit tests
make test-netns   # network tests in namespaces, in a privileged container
make helm-check   # helm lint, render and kubeconform of charts/podexit/ci
make e2e          # kind cluster, E2E_DRIVER, E2E_CNI, E2E_VXLAN_PORT
```

`make e2e` needs `kind`, `helm`, `kubectl` and Docker. The kind nodes use the kernel of the
Docker host, so load the tunnel modules there: `modprobe -a fou fou6 br_netfilter`.

## License

GPL-3.0-only, see [LICENSE](LICENSE).
