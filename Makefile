VERSION ?= dev
LDFLAGS = -s -w -X main.version=$(VERSION)
GOLANGCI_LINT_VERSION = $(shell cat hack/golangci-lint.version)

.PHONY: build
build:
	CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "$(LDFLAGS)" -o bin/podexit ./cmd/podexit

.PHONY: test
test:
	go test -race ./...

.PHONY: lint
lint:
	GOOS=linux go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run

# Netns tests need root and a Linux kernel, so they run in a privileged container.
# On a non-Linux machine that container is inside colima or another VM.
NETNSTEST = docker run --rm --privileged -v $(CURDIR):/src -w /src -e GOFLAGS=-buildvcs=false \
	golang:1.27-alpine sh -c 'apk add --no-cache -q nftables iproute2 && go test -tags netnstest -count=1 ./...'

.PHONY: test-netns
test-netns:
	$(NETNSTEST)

.PHONY: helm-check
helm-check:
	hack/check-chart.sh

# E2E_DRIVER is fou, gue, vxlan or ipip. The kind nodes share the kernel of the
# Docker host, so it needs the fou and fou6 modules for fou and gue:
#   modprobe -a fou fou6
# E2E_CNI is cilium, kindnet, calico, flannel or kube-router. Flannel needs the
# br_netfilter module on the Docker host too. E2E_CLUSTER names the kind cluster.
# E2E_VXLAN_PORT sets tunnel.vxlan.port, the chart default if empty.
E2E_DRIVER ?= fou
E2E_CNI ?= cilium
E2E_VXLAN_PORT ?=

.PHONY: e2e
e2e:
	E2E_DRIVER=$(E2E_DRIVER) E2E_CNI=$(E2E_CNI) E2E_VXLAN_PORT=$(E2E_VXLAN_PORT) go test -tags e2e -count=1 -timeout 40m -v ./test/e2e
