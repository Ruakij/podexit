# Annotations

Pods set them in the routed namespaces. The webhook rejects an invalid value at admission.

| Annotation | Value | |
|---|---|---|
| `podexit.ruakij.github.io/ports` | `tcp/6517,udp/6517`, `tcp/8080@6` | inbound forwards from the VPN interface, `@4` or `@6` restricts the family. Only `forwardAllow` grants them |
| `podexit.ruakij.github.io/ipv4`, `.../ipv6` | an address | static tunnel address from the static range |
| `podexit.ruakij.github.io/peers` | `none`, `workload`, `namespace`, `cluster` or `vpn/sonarr,vpn/radarr-0` | who may reach this pod through the tunnel, narrowed by `peerTraffic` |
| `podexit.ruakij.github.io/families` | `ipv4`, `ipv6` or both | inner families the pod routes |
| `podexit.ruakij.github.io/injected` | digest | set by the webhook, compared by the controller |
