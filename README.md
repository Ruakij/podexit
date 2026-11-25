# podexit

[![Helm](https://img.shields.io/badge/dynamic/yaml?url=https%3A%2F%2Fruakij.github.io%2Fpodexit%2Findex.yaml&query=%24.entries%5B%27podexit%27%5D%5B0%5D.version&label=Helm&logo=helm&color=0F1689&prefix=v)](#install)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-1.33%2B-326CE5?logo=kubernetes&logoColor=white)](#requirements)
[![Linux](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-FCC624?logo=linux&logoColor=black)](#requirements)
[![License](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)

**Routes all traffic of the pods in selected namespaces through one gateway pod,
IPv4 and IPv6, with no leak in any state.**

A webhook injects a client sidecar into every pod of the routed namespaces. The
sidecar locks the pod network, asks the gateway for its parameters and builds an
tunnel to it. The gateway sends the traffic out through a VPN client in its own
pod (gluetun or any other) or, in direct mode, straight out of its own eth0.

## Contents
- [Why](#why)
- [Features](#features)
- [Requirements](#requirements)
- [Install](#install)
- [Configuration](#configuration): [Annotations](#annotations)
- [How it works](#how-it-works)
- [Development](#development)
- [License](#license)

## Why

A pod that must leave the cluster through a VPN or a fixed address has to do so
in every state: while the sidecar starts, while the gateway restarts, while the VPN
reconnects and during an upgrade. Shell scripts that append iptables rules leave
gaps in each of these. podexit locks the pod network with one atomic nftables table
before it changes a route, keeps the lock for the pod lifetime, and renders an
NetworkPolicy as a second layer.

Tunnel addresses derive from the pod IP, so nothing is allocated or stored. The
gateway computes its peers from the pod watch alone.

## Features

- IPv4 and IPv6 as equals, for the traffic in the tunnel and for the outer packets.
- Four tunnel drivers: `fou` (default), `gue`, `vxlan` and `ipip`, each with
  configurable ports.
- Two exit modes: `vpn` (a VPN client container in the gateway pod owns the exit
  interface) and `direct` (the gateway pod eth0 is the exit).
- Leak lock in the pod netns, a default NetworkPolicy for the routed pods and an
  admission policy that keeps the podexit annotations of running pods fixed and
  denies ephemeral containers with NET_ADMIN, SYS_ADMIN, SYS_PTRACE or privileges.
- Inbound port forwards, static tunnel addresses and peer traffic between pods by
  [annotation](#annotations).
- DNS for `<pod>.<namespace>.podexit.internal` and its reverse lookup, served by the
  gateway.
- Stale sidecars follow upgrades: the webhook stamps each pod with a digest of the
  sidecar it injected, the gateway evicts pods with an older digest one at a time.
- One static binary in a `scratch` image. The webhook has no capabilities. The
  gateway has only `NET_ADMIN`. The RBAC is one namespaced Role per routed namespace
  and one Role in the release namespace that reads the control Service by name.
  There is no ClusterRole.

## Requirements

- Kubernetes 1.33 or newer, for native sidecar containers and the
  ValidatingAdmissionPolicy API.
- [cert-manager](https://cert-manager.io) for the webhook certificate. An own
  issuer can be set with `tls.certManager.issuerRef`.
- Linux nodes. `fou` and `gue` need the kernel modules `fou`
  and `fou6` (`modprobe -a fou fou6`, they are not autoloaded). `vxlan` and `ipip`
  need nothing extra.
- A namespace for the release that allows a privileged init container. The
  gateway sets `net.ipv4.ip_forward` and the IPv6 equivalents with it, so the
  namespace needs the Pod Security level `privileged`. The gateway container itself
  is root with `NET_ADMIN` only.
- A CNI that enforces NetworkPolicy, when `networkPolicy.enabled` is on.

On Cilium:

- Set `policyCIDRMatchMode=nodes`. The gateway policy reaches the API server by an
  `ipBlock` rule, which matches a node address only then.
- A routed pod egresses with the address of the node that runs the gateway, since
  the gateway pod is masqueraded there. Check it from a routed pod with
  `curl` against an echo service.
- `vxlan` uses port 4789. The Linux default 8472 is the Cilium tunnel port, and Cilium
  drops pod traffic to it ([cilium#15991](https://github.com/cilium/cilium/issues/15991)).
- `ipip` needs a CNI that forwards IP protocols 4 and 41. It is experimental.

## Install

From the Helm repository:

```sh
helm repo add podexit https://ruakij.github.io/podexit
helm repo update
helm install podexit podexit/podexit -n podexit --create-namespace [values]
```

Or straight from the OCI registry, which is also where prereleases go. A minimal
direct mode install:

```sh
helm install podexit oci://ghcr.io/ruakij/charts/podexit -n podexit --create-namespace \
  --set 'routedNamespaces={vpn}' \
  --set cluster.podCIDRIPv4=10.42.0.0/16 \
  --set 'cluster.serviceCIDRs={10.43.0.0/16}' \
  --set 'cluster.localCIDRs={10.0.0.0/8}' \
  --set 'cluster.dnsServers={10.43.0.10}' \
  --set exit.mode=direct --set dns.upstream=1.1.1.1
```

`routedNamespaces`, `cluster.podCIDRIPv4`, `cluster.localCIDRs` and
`cluster.dnsServers` are required. The release namespace cannot be routed, since
the gateway would route itself. In `vpn` mode the VPN client container goes into
`gateway.extraContainers`, see the example in [values.yaml](charts/podexit/values.yaml).

The image is `ghcr.io/ruakij/podexit`. Image and chart are signed with cosign
(keyless):

```sh
cosign verify --certificate-identity-regexp '^https://github.com/Ruakij/podexit/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/ruakij/podexit:<version>
```

## Configuration

All values are documented in [values.yaml](charts/podexit/values.yaml) in the helm-docs
format. The main ones:

| Value | Default | |
|---|---|---|
| `routedNamespaces` | `[]` | namespaces whose pods are routed, required |
| `exit.mode` | `vpn` | `vpn` or `direct` |
| `tunnel.driver` | `fou` | `fou`, `gue`, `vxlan` or `ipip` |
| `tunnel.outerFamily` | `ipv4` | family of the outer packets |
| `tunnel.ipv4`, `tunnel.ipv6` | `198.18.0.0/15`, `fdc5:1a3e:9b07::/64` | tunnel prefixes, empty switches a family off |
| `peerTraffic` | `none` | how far pods reach each other through the tunnel |
| `forwardAllow` | `[]` | port forwards pods may request by annotation |
| `evict.enabled` | `true` | evict pods with a stale sidecar |
| `networkPolicy.enabled` | `true` | render the policies of the routed pods and the gateway |
| `controller.denyPrivileged` | `true` | deny routed pods with a privileged container or one that adds `NET_ADMIN` or `SYS_ADMIN`, since such a container can remove the leak lock |
| `guardPolicy.enabled` | `true` | deny changes of the podexit annotations and privileged ephemeral containers on pods of routed namespaces |

### Annotations

Pods set them in the routed namespaces. The webhook rejects an invalid value at
admission.

| Annotation | Value | |
|---|---|---|
| `podexit.ruakij.github.io/ports` | `tcp/6517,udp/6517`, `tcp/8080@6` | inbound forwards from the VPN interface, `@4` or `@6` restricts the family. Only `forwardAllow` grants them |
| `podexit.ruakij.github.io/ipv4`, `.../ipv6` | an address | static tunnel address from the static range |
| `podexit.ruakij.github.io/peers` | `none`, `workload`, `namespace`, `cluster` or `vpn/sonarr,vpn/radarr-0` | who may reach this pod through the tunnel, narrowed by `peerTraffic` |
| `podexit.ruakij.github.io/families` | `ipv4`, `ipv6` or both | inner families the pod routes |
| `podexit.ruakij.github.io/injected` | digest | set by the webhook, read by the gateway |

## How it works

1. The webhook (`podexit controller`, failurePolicy Fail) adds the `podexit-client`
   native sidecar as the first init container and sets the pod DNS servers to the
   gateway tunnel addresses. A hostNetwork pod in a routed namespace is denied.
2. The sidecar installs the leak lock, an nftables table that drops everything
   except the cluster CIDRs, the gateway control port and the tunnel devices. It
   stays for the pod lifetime.
3. The sidecar asks the gateway on the control port (TCP 4790 of the gateway
   Service) for the tunnel parameters, builds its end of the tunnel and sets the
   default routes through it. The startup probe holds the app containers back until
   that is done.
4. The gateway watches the pods of the routed namespaces, derives each tunnel address
   from the pod IP and keeps the peer devices and the nftables forward rules in line.
5. Traffic leaves through the VPN interface of the VPN client, or through eth0 in
   direct mode. The node masquerades the latter as for any pod.
6. A change of the sidecar render (image, flags) changes the digest. The gateway
   evicts the pods with an older one, and their controller recreates them.

## Development

```sh
make build        # static binary in bin/
make test         # unit tests with -race
make lint         # golangci-lint at the pinned version
make test-netns   # nftables, routes and tunnels in network namespaces, in a privileged container
make helm-check   # helm lint, render and kubeconform of every values file in charts/podexit/ci
make e2e          # kind with Cilium, E2E_DRIVER=fou|gue|vxlan|ipip
```

`make e2e` needs `kind`, `helm`, `kubectl` and Docker. The kind nodes share the
kernel of the Docker host, so `fou` and `gue` need `modprobe -a fou fou6` there, in
colima `colima ssh -- sudo modprobe -a fou fou6`. `E2E_KEEP=1` leaves the cluster
running, `E2E_SKIP_BUILD=1` reuses the images.

## License

GPL-3.0-only, see [LICENSE](LICENSE).
