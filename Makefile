GO               ?= go
GOLANGCI_VERSION := v2.14.0
VULN_VERSION     := v1.11.0
GORELEASER_VERSION := v2.20.7
# This is built first, because it can check the code for other systems only if it runs on this one.
GOLANGCI         := bin/golangci-lint-$(GOLANGCI_VERSION)
GORELEASER       := $(GO) run github.com/goreleaser/goreleaser/v2@$(GORELEASER_VERSION)
GOVULNCHECK      := $(GO) run golang.org/x/vuln/cmd/govulncheck@$(VULN_VERSION)
# What is left is mostly errors that the standard library says are possible, and that never happen.
MIN_COVERAGE     := 95
FUZZTIME         ?= 15s
SOURCES          := *.go cmd internal qr
PLATFORMS        := darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 linux/386 windows/amd64 windows/arm64
# Every module that cryptically needs. A new one is always a decision.
DEPENDENCIES     := \
	github.com/boombuler/barcode \
	golang.org/x/crypto \
	golang.org/x/sys \
	golang.org/x/term

export CGO_ENABLED = 0

.DEFAULT_GOAL := help

.PHONY: help
help: ## List the targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z0-9-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: check
check: deps-check fmt-check build-platforms release-check lint cover test-race fuzz independent vuln ## Run everything CI runs

.PHONY: deps-check
deps-check: ## Fail if go.mod is not tidy or cryptically has gained a dependency
	$(GO) mod tidy -diff
	$(GO) mod verify
	@want="$$(printf '%s\n' $(DEPENDENCIES) | LC_ALL=C sort)"; \
	found="$$(for system in darwin linux windows; do \
		GOOS=$$system $(GO) list -deps -test -f '{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}' ./...; \
		done | grep . | LC_ALL=C sort -u)"; \
	if [ "$$found" != "$$want" ]; then \
		echo "the dependencies are not the ones listed in Makefile, found:"; echo "$$found"; exit 1; fi

.PHONY: build
build: ## Build bin/cryptically for this computer
	$(GO) build -trimpath -o bin/cryptically ./cmd/cryptically

.PHONY: install
install: ## Install cryptically in GOPATH/bin
	$(GO) install -trimpath ./cmd/cryptically

.PHONY: snapshot
snapshot: ## Build all of a release in dist, without publishing
	$(GORELEASER) release --snapshot --clean

.PHONY: release
release: ## Build a tagged version, and upload it as a draft. Only the release workflow runs this
	$(GORELEASER) release --clean

.PHONY: release-check
release-check: ## Check the GoReleaser configuration
	$(GORELEASER) check

.PHONY: fmt
fmt: ## Format the code
	gofmt -w $(SOURCES)

.PHONY: fmt-check
fmt-check: ## Fail if any file is not formatted
	@files="$$(gofmt -l $(SOURCES))"; if [ -n "$$files" ]; then \
		echo "not formatted, run 'make fmt':"; echo "$$files"; exit 1; fi

.PHONY: build-platforms
build-platforms: ## Compile the code and tests for every supported platform
	@set -e; for platform in $(PLATFORMS); do echo "$$platform"; \
		GOOS=$${platform%/*} GOARCH=$${platform#*/} $(GO) vet ./...; done

$(GOLANGCI):
	GOBIN='$(CURDIR)/bin' $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)
	mv bin/golangci-lint '$@'

.PHONY: lint
lint: $(GOLANGCI) ## Run golangci-lint for every supported system
	GOOS=darwin $(GOLANGCI) run ./...
	GOOS=linux $(GOLANGCI) run ./...
	GOOS=windows $(GOLANGCI) run ./...

.PHONY: test
test: ## Run the tests
	$(GO) test ./...

.PHONY: test-race
test-race: ## Run the tests with the race detector
	CGO_ENABLED=1 $(GO) test -race ./...

.PHONY: cover
cover: ## Run the tests and fail if coverage drops below MIN_COVERAGE
	$(GO) test -coverpkg=$$($(GO) list ./... | paste -sd, -) -coverprofile=coverage.out ./...
	@$(GO) tool cover -func=coverage.out | awk '/^total:/ {sub("%", "", $$3); print "coverage: " $$3 "%"; \
		if ($$3 + 0 < $(MIN_COVERAGE)) {print "below the minimum of $(MIN_COVERAGE)%"; exit 1}}'

.PHONY: fuzz
fuzz: ## Run each fuzz test for FUZZTIME
	$(GO) test -run '^$$' -fuzz '^FuzzReader$$' -fuzztime $(FUZZTIME) .
	$(GO) test -run '^$$' -fuzz '^FuzzKeys$$' -fuzztime $(FUZZTIME) .
	$(GO) test -run '^$$' -fuzz '^FuzzJoin$$' -fuzztime $(FUZZTIME) ./qr
	$(GO) test -run '^$$' -fuzz '^FuzzJoinSet$$' -fuzztime $(FUZZTIME) ./qr
	$(GO) test -run '^$$' -fuzz '^FuzzJoinShares$$' -fuzztime $(FUZZTIME) ./qr
	$(GO) test -run '^$$' -fuzz '^FuzzReadPNG$$' -fuzztime $(FUZZTIME) ./qr

# This image has Python and OpenSSL 3.5.
INDEPENDENT_IMAGE := golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50

.PHONY: independent
independent: ## Decrypt files with a separate program, which has no code from here. This needs Docker
	GOOS=linux $(GO) build -trimpath -o bin/independent/cryptically ./cmd/cryptically
	docker run --rm --network none -v '$(CURDIR)/testdata:/testdata:ro' -v '$(CURDIR)/bin/independent:/program:ro' \
		$(INDEPENDENT_IMAGE) python3 /testdata/independent/check.py /program/cryptically /testdata/v1

.PHONY: vuln
vuln: ## Scan for known vulnerabilities, test code included
	$(GOVULNCHECK) -test ./...
