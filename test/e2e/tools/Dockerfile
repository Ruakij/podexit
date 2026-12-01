# Test image: the routed pods run their app container from it, and the echo server on
# the kind network (outside every local CIDR) does too. The vpn mode case runs the VPN
# client in the gateway pod and the VPN server in the echo container, both with
# wireguard-tools.
FROM alpine:3.24
RUN apk add --no-cache curl nftables iproute2 bind-tools busybox-extras wireguard-tools
