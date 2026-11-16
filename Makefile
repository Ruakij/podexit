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
