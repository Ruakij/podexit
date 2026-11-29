# Cross-compiling from the build platform, so a multi-arch build needs no
# emulated toolchain.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETARCH
ARG version=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags "-s -w -X main.version=${version}" -o /out/podexit ./cmd/podexit

# The binary is static, so the image needs nothing else: no shell or tools for
# anyone who gets code execution in the gateway or in a routed pod.
FROM scratch
# The client and the gateway need root to keep NET_ADMIN, the controller overrides the
# user in its pod spec.
USER 0:0
COPY --from=build /out/podexit /podexit
ENTRYPOINT ["/podexit"]
