# Annotations

## Contents
- [Set by the operator](#set-by-the-operator)
- [Set by podexit](#set-by-podexit)

## Set by the operator

These go on a pod, usually in the pod template of its Deployment or StatefulSet. They take
effect only in the namespaces of `routedNamespaces`. A pod with an invalid value is
rejected when it is created. While `guardPolicy.enabled` is on, no podexit annotation can
change after the pod is created.

| Annotation | Example | Effect |
|---|---|---|
| `podexit.ruakij.github.io/ports` | `tcp/6517,udp/6517`, `tcp/8080@6` | Forwards these ports from the VPN interface to the pod. `@4` or `@6` limits a forward to IPv4 or IPv6. Only ports that `forwardAllow` grants the ServiceAccount of the pod are opened |
| `podexit.ruakij.github.io/ipv4`, `podexit.ruakij.github.io/ipv6` | `198.19.0.10`, `fdd1:f776:87a9::10` | Fixed tunnel address of the pod. IPv4: in the upper half of `tunnel.ipv4`, after the gateway address. IPv6: `::2` to `::ffff` of `tunnel.ipv6` |
| `podexit.ruakij.github.io/peers` | `none`, `workload`, `namespace`, `cluster` or `vpn/sonarr,vpn/radarr-0` | Which pods may reach this pod through the tunnel: a scope, or a list of `<namespace>/<workload or pod>`. `peerTraffic` sets the widest scope allowed |
| `podexit.ruakij.github.io/families` | `ipv4`, `ipv6` or `ipv4,ipv6` | IP families the pod sends through the tunnel. Without it, every family the tunnel carries |

## Set by podexit

The webhook writes these when the pod is created.

| Annotation | Content |
|---|---|
| `podexit.ruakij.github.io/injected` | Digest of the injected sidecar. The controller replaces pods whose digest is outdated |
| `podexit.ruakij.github.io/admitted` | Hash of the operator annotations at admission. The gateway applies fixed addresses and peers only while the annotations still match it |
