CARGO ?= cargo
GO ?= go
SUDO ?= sudo
GOLANGCI_LINT ?= golangci-lint
FEATURES ?= cli
TARGET_DIR = $(abspath $(or $(CARGO_TARGET_DIR),target))
STATIC_TARGET ?= $(shell uname -m)-unknown-linux-musl

VERSION ?= $(shell git describe --match 'v[0-9]*' --dirty='.m' --always --tags)
GIT_COMMIT ?= $(shell git rev-parse --short HEAD)
BUILD_TIME ?= $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')

NYDUSIFY_VERSION_PKG = github.com/dragonflyoss/nydus/nydusify/internal/version
NYDUSIFY_LDFLAGS = -s -w -X $(NYDUSIFY_VERSION_PKG).GitVersion=$(VERSION) \
	-X $(NYDUSIFY_VERSION_PKG).GitCommit=$(GIT_COMMIT) -X $(NYDUSIFY_VERSION_PKG).BuildTime=$(BUILD_TIME)
SNAPSHOTTER_VERSION_PKG = github.com/dragonflyoss/nydus/nydus-snapshotter/internal/version
SNAPSHOTTER_LDFLAGS = -s -w -X $(SNAPSHOTTER_VERSION_PKG).GitVersion=$(VERSION) \
	-X $(SNAPSHOTTER_VERSION_PKG).GitCommit=$(GIT_COMMIT) -X $(SNAPSHOTTER_VERSION_PKG).BuildTime=$(BUILD_TIME)
SNAPSHOTTER_IMAGE ?= ghcr.io/dragonflyoss/nydus-snapshotter
DOCKER_BUILD_FLAGS ?=

COVERAGE ?= 0
COVERAGE_DIR ?= $(CURDIR)/coverage
COVERAGE_MKDIR = $(if $(filter 1,$(COVERAGE)),mkdir -p "$(COVERAGE_DIR)/raw/rust" "$(COVERAGE_DIR)/raw/go")
COVERAGE_BUILD_ENV = $(if $(filter 1,$(COVERAGE)),eval "$$($(CARGO) llvm-cov show-env --sh)" && CARGO_PROFILE_CI_STRIP=none LLVM_PROFILE_FILE="$(TARGET_DIR)/coverage-build/%m.profraw")
COVERAGE_GO_BUILD = $(if $(filter 1,$(COVERAGE)),-cover -covermode=atomic -coverpkg=./...)
COVERAGE_GO_TEST = $(if $(filter 1,$(COVERAGE)),-coverpkg=./... -coverprofile="$(COVERAGE_DIR)/$(1).out")
COVERAGE_RUN_ENV = $(if $(filter 1,$(COVERAGE)),LLVM_PROFILE_FILE="$(COVERAGE_DIR)/raw/rust/nydus-%8m.profraw" GOCOVERDIR="$(COVERAGE_DIR)/raw/go")
GO_TEST_SUDO = -exec "$(SUDO) -E env PATH=$$PATH"

E2E_FEATURES ?= cli,fuse,fileio,dragonfly
EXPERIMENTAL_FEATURES ?= cli,fuse,fileio,nbd,fanotify,ublk,uffd
E2E_PKG ?= ./...
E2E_RUN ?=
E2E_SKIP ?=
E2E_TAGS ?=
E2E_PARALLEL ?= 8
E2E_COUNT ?= 1
E2E_TIMEOUT ?= 15m
E2E_GO_TEST_ARGS ?=
BENCH ?= .
NYDUS_BIN ?= $(TARGET_DIR)/ci/nydus
NYDUS_STATIC_BIN ?= $(TARGET_DIR)/$(STATIC_TARGET)/ci/nydus
NYDUSIFY_BIN ?= $(CURDIR)/nydusify/nydusify
NYDUS_WRITER_BIN ?= $(TARGET_DIR)/ci/examples/writer-fixture
NYDUS_E2E_CACHE ?= $(CURDIR)/.test-tmp/e2e-cache
E2E_ENV = NYDUS_BIN="$(NYDUS_BIN)" NYDUS_STATIC_BIN="$(NYDUS_STATIC_BIN)" NYDUSIFY_BIN="$(NYDUSIFY_BIN)" NYDUS_WRITER_BIN="$(NYDUS_WRITER_BIN)" \
	NYDUS_E2E_CACHE="$(NYDUS_E2E_CACHE)" TMPDIR="$(CURDIR)/.test-tmp" $(COVERAGE_RUN_ENV)

BASELINE_VERSION ?= v3.0.0-beta.3
BASELINE_ARCH ?= $(shell uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
BASELINE_DIR = $(CURDIR)/.test-tmp/baseline/$(BASELINE_VERSION)
BASELINE_NYDUS = $(BASELINE_DIR)/nydus-static/nydus
COMPATIBILITY_DIR = $(CURDIR)/.test-tmp/compatibility
FORWARD_INCOMPATIBLE = (merged-|huge-)?(tar-)?erofs-(lz4|zstd)

build:
	$(CARGO) build -p nydus --features "$(FEATURES)"
.PHONY: build

release:
	$(CARGO) build -p nydus --release --features "$(FEATURES)"
.PHONY: release

build-ci:
	$(COVERAGE_BUILD_ENV) $(CARGO) build -p nydus --profile ci --features "$(FEATURES)"
	$(CARGO) build -p nydus-core --profile ci --example writer-fixture
.PHONY: build-ci

build-static:
	RUSTFLAGS='-C target-feature=+crt-static' CC_$(subst -,_,$(STATIC_TARGET))=musl-gcc \
		$(CARGO) build -p nydus --profile ci --target $(STATIC_TARGET) --features "$(FEATURES)"
.PHONY: build-static

build-coverage: COVERAGE = 1
build-coverage: FEATURES = $(E2E_FEATURES)
build-coverage: build-ci build-nydusify
.PHONY: build-coverage

build-nydusify:
	cd nydusify && CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false $(COVERAGE_GO_BUILD) \
		-ldflags '$(NYDUSIFY_LDFLAGS)' -o nydusify .
.PHONY: build-nydusify

build-snapshotter:
	cd nydus-snapshotter && CGO_ENABLED=0 $(GO) build -trimpath $(COVERAGE_GO_BUILD) \
		-ldflags '$(SNAPSHOTTER_LDFLAGS)' -o bin/nydus-snapshotter ./cmd/nydus-snapshotter
.PHONY: build-snapshotter

docker-build-snapshotter:
	docker buildx build -f nydus-snapshotter/Dockerfile $(DOCKER_BUILD_FLAGS) \
		-t $(SNAPSHOTTER_IMAGE):$(VERSION) .
.PHONY: docker-build-snapshotter

crate:
	$(CARGO) package --workspace
.PHONY: crate

test:
	$(CARGO) test --workspace
.PHONY: test

test-nydusify: build-ci
	$(COVERAGE_MKDIR)
	cd nydusify && $(COVERAGE_RUN_ENV) NYDUS_TEST_BUILDER="$(NYDUS_BIN)" \
		$(GO) test -race -count=1 $(call COVERAGE_GO_TEST,go-unit-integration) ./...
.PHONY: test-nydusify

test-snapshotter:
	$(COVERAGE_MKDIR)
	cd nydus-snapshotter && $(GO) test $(GO_TEST_SUDO) -race -count=1 $(call COVERAGE_GO_TEST,go-snapshotter-unit) ./...
.PHONY: test-snapshotter

coverage-report:
	set -e; eval "$$($(CARGO) llvm-cov show-env --sh)"; i=0; \
	for f in $$(find "$(COVERAGE_DIR)" -name '*.profraw'); do \
		i=$$((i + 1)); cp "$$f" "$$CARGO_LLVM_COV_TARGET_DIR/e2e-$$i.profraw"; \
	done; \
	$(CARGO) llvm-cov report --profile ci --lcov --output-path "$(COVERAGE_DIR)/rust-e2e.lcov"
	set -e; dirs=$$(find "$(COVERAGE_DIR)" -name 'covmeta.*' -printf '%h\n' | sort -u | paste -sd,); \
	if [ -n "$$dirs" ]; then $(GO) tool covdata textfmt -i="$$dirs" -o="$(COVERAGE_DIR)/go-e2e.out"; fi
.PHONY: coverage-report

benchmark: FEATURES = cli,fuse,fileio
benchmark: build-ci
	$(MAKE) e2e-run E2E_PKG=./bench/ E2E_RUN='^$$$$' E2E_GO_TEST_ARGS='-bench "$(subst $$,$$$$,$(BENCH))" -benchtime 1x' E2E_TIMEOUT=60m
.PHONY: benchmark

fmt-snapshotter:
	cd nydus-snapshotter && $(GOLANGCI_LINT) fmt
.PHONY: fmt-snapshotter

lint-snapshotter:
	cd nydus-snapshotter && $(GOLANGCI_LINT) run
.PHONY: lint-snapshotter

generate-snapshotter:
	cd nydus-snapshotter && $(GO) generate ./...
.PHONY: generate-snapshotter

e2e-run:
	mkdir -p $(CURDIR)/.test-tmp
	$(COVERAGE_MKDIR)
	cd tests/e2e && $(E2E_ENV) $(GO) test $(GO_TEST_SUDO) -v -count $(E2E_COUNT) \
		-timeout $(E2E_TIMEOUT) -parallel $(E2E_PARALLEL) $(if $(strip $(E2E_TAGS)),-tags '$(E2E_TAGS)',) \
		$(if $(strip $(E2E_RUN)),-run '$(E2E_RUN)',) $(if $(strip $(E2E_SKIP)),-skip '$(E2E_SKIP)',) \
		$(E2E_PKG) $(E2E_GO_TEST_ARGS)
.PHONY: e2e-run

e2e: FEATURES = $(E2E_FEATURES)
e2e: build-ci build-nydusify
	$(MAKE) e2e-run E2E_PKG='$(E2E_PKG)'
.PHONY: e2e

e2e-ga: E2E_PKG = ./conformance/... ./api/... ./build/... ./tar/... ./export/... ./nydusify/... ./registry/... ./cache/... ./fault/... ./soak/... ./kernel/... ./util/...
e2e-ga: e2e
.PHONY: e2e-ga

e2e-dragonfly: E2E_PKG = ./dragonfly/...
e2e-dragonfly: e2e
.PHONY: e2e-dragonfly

e2e-snapshotter: FEATURES = $(E2E_FEATURES)
e2e-snapshotter: build-ci build-nydusify build-snapshotter
	$(MAKE) e2e-run E2E_PKG=./snapshotter/...
.PHONY: e2e-snapshotter

e2e-workloads: FEATURES = cli,fuse
e2e-workloads: build-ci build-nydusify build-snapshotter
	$(MAKE) e2e-run E2E_PKG=./snapshotter/... E2E_TAGS=manual E2E_RUN='^Test(EROFS)?Workloads$$$$' E2E_TIMEOUT=60m
.PHONY: e2e-workloads

e2e-compatibility: FEATURES = $(E2E_FEATURES)
e2e-compatibility: build-ci build-nydusify
	mkdir -p $(BASELINE_DIR)
	cd $(BASELINE_DIR) && curl -fsSL --retry 2 -O https://github.com/dragonflyoss/nydus/releases/download/$(BASELINE_VERSION)/nydus-static-$(BASELINE_VERSION)-linux-$(BASELINE_ARCH).tgz{,.sha256sum} \
		&& sha256sum -c nydus-static-$(BASELINE_VERSION)-linux-$(BASELINE_ARCH).tgz.sha256sum && tar -xzf nydus-static-$(BASELINE_VERSION)-linux-$(BASELINE_ARCH).tgz
	NYDUS_BIN=$(BASELINE_NYDUS) NYDUS_E2E_COMPATIBILITY_DIR=$(COMPATIBILITY_DIR)/historical $(MAKE) e2e-run E2E_PKG=./compatibility/... E2E_RUN='^TestRead$$$$' E2E_GO_TEST_ARGS=-update E2E_TIMEOUT=10m
	NYDUS_E2E_COMPATIBILITY_DIR=$(COMPATIBILITY_DIR)/current $(MAKE) e2e-run E2E_PKG=./compatibility/... E2E_RUN='^TestRead$$$$' E2E_GO_TEST_ARGS=-update E2E_TIMEOUT=10m
	NYDUS_E2E_COMPATIBILITY_DIR=$(COMPATIBILITY_DIR)/historical NYDUS_E2E_COMPATIBILITY_VERSIONS=$(BASELINE_VERSION) $(MAKE) e2e-run E2E_PKG=./compatibility/... E2E_TIMEOUT=2m
	NYDUS_E2E_COMPATIBILITY_DIR=$(COMPATIBILITY_DIR)/current $(MAKE) e2e-run E2E_PKG=./compatibility/... E2E_RUN='^TestRead$$$$' E2E_TIMEOUT=2m
	NYDUS_E2E_COMPATIBILITY_DIR=$(COMPATIBILITY_DIR)/current $(MAKE) e2e-run E2E_PKG=./compatibility/... E2E_RUN='^TestRead$$$$/[^/]+/[^/]+/^(Check|FUSE|Export)$$$$' \
		E2E_SKIP='^TestRead$$$$/[^/]+/^$(FORWARD_INCOMPATIBLE)$$$$' E2E_TIMEOUT=2m NYDUS_BIN=$(BASELINE_NYDUS)
.PHONY: e2e-compatibility

e2e-experimental: FEATURES = $(EXPERIMENTAL_FEATURES)
e2e-experimental: build-ci build-nydusify
	$(MAKE) e2e-run E2E_PKG=./experimental/...
	$(MAKE) e2e-run E2E_PKG=./conformance/... E2E_RUN='^Test(NBD|Ublk|Fanotify)$$$$'
.PHONY: e2e-experimental

e2e-soak: export NYDUS_E2E_SOAK_DURATION ?= 1h
e2e-soak: export NYDUS_E2E_SOAK_CYCLES ?= 120
e2e-soak: FEATURES = cli,fuse,fileio
e2e-soak: build-ci build-nydusify
	$(MAKE) e2e-run E2E_PKG=./soak/... E2E_TIMEOUT=80m
.PHONY: e2e-soak

e2e-hugetar: FEATURES = cli,fuse,fileio
e2e-hugetar: build-ci build-nydusify
	$(MAKE) e2e-run E2E_PKG=./tar/ E2E_TAGS=manual E2E_RUN='^TestHugeSparseCorpus' E2E_TIMEOUT=80m
.PHONY: e2e-hugetar

e2e-hugeimage: FEATURES = cli,fuse
e2e-hugeimage: build-ci build-nydusify
	$(MAKE) e2e-run E2E_PKG=./nydusify/ E2E_TAGS=manual E2E_RUN='^TestHugeImage$$$$' E2E_TIMEOUT=24h
.PHONY: e2e-hugeimage

e2e-convert: FEATURES = cli,fuse
e2e-convert: build-ci build-nydusify
	$(MAKE) e2e-run E2E_PKG=./nydusify/ E2E_TAGS=manual E2E_RUN='^TestConvertPublicImages$$$$' E2E_TIMEOUT=140m
.PHONY: e2e-convert

clean:
	$(CARGO) clean
	rm -rf nydusify/nydusify nydus-snapshotter/bin coverage .test-tmp
.PHONY: clean
