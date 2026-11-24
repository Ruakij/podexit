# Test image: the routed pods run their app container from it, and the echo server on
# the kind network (outside every local CIDR) does too.
FROM alpine:3.23
RUN apk add --no-cache curl nftables iproute2 bind-tools busybox-extras
