BINARY  := attache
PKG     := ./...
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X main.Version=$(VERSION)

.DEFAULT_GOAL := check

.PHONY: check
check: fmt-check vet test ## fmt, vet and test — run this before pushing

.PHONY: build
build: ## build the binary into ./bin
	@mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/attache

.PHONY: install
install: ## install the binary into GOPATH/bin
	go install -ldflags "$(LDFLAGS)" ./cmd/attache

.PHONY: test
test: ## run the full test suite with the race detector
	go test -race -count=1 $(PKG)

.PHONY: test-short
test-short: ## run tests without the race detector
	go test $(PKG)

.PHONY: cover
cover: ## report per-package coverage
	go test -coverprofile=coverage.out $(PKG)
	go tool cover -func=coverage.out | tail -20

.PHONY: vet
vet:
	go vet $(PKG)

.PHONY: fmt
fmt: ## format all Go files
	gofmt -w ./cmd ./internal

.PHONY: fmt-check
fmt-check:
	@out=$$(gofmt -l ./cmd ./internal); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

.PHONY: demo
demo: build ## run the end-to-end demo in a throwaway directory
	./scripts/demo.sh ./bin/$(BINARY)

.PHONY: docker-build
docker-build: ## build the container image
	docker build -t $(BINARY):$(VERSION) .

.PHONY: docker-test
docker-test: ## run the test suite inside the build image
	docker build --target test .

.PHONY: clean
clean:
	rm -rf bin coverage.out

.PHONY: help
help: ## list targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'
