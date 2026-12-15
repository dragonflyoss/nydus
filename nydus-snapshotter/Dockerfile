# syntax=docker/dockerfile:1

# Build from the repository root, so the image carries the nydus binary of the
# same commit:
#
#   docker buildx build -f nydus-snapshotter/Dockerfile \
#     --platform linux/amd64,linux/arm64 -t <image> .
#
# `make docker-build-snapshotter` adds the build args naming the version and
# the commit, which the binaries report as unknown without them.
#
# The release workflow (.github/workflows/release.yml) builds both binaries
# once for its tarball and replaces the binaries stage with them, so the image
# holds exactly the released binaries:
#
#   docker buildx build -f nydus-snapshotter/Dockerfile \
#     --build-context binaries=<dir holding nydus and nydus-snapshotter> -t <image> .
#
# The image holds what the installer copies onto the host, each file at the
# path it has there.
#
#   /usr/local/bin/{nydus-snapshotter,nydus}  nydus goes to its version directory on the host,
#                                             which nydusd.binary is linked to
#   /etc/systemd/system/nydus-snapshotter-v3.service
#   /etc/nydus-snapshotter/  default config.yaml, shadowed by the ConfigMap

# nydus runs on the host, so it is a static musl build with the release
# workflow's features and environment. It builds on the target platform, as
# dragonflyoss/client's image does, instead of cross-compiling C dependencies.
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS nydus

RUN apt-get update && apt-get install -y --no-install-recommends cmake libprotobuf-dev musl-tools protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY nydus nydus
COPY nydus-backend nydus-backend
COPY nydus-config nydus-config
COPY nydus-core nydus-core
COPY nydus-error nydus-error
COPY nydus-format nydus-format
COPY nydus-storage nydus-storage
COPY nydus-telemetry nydus-telemetry
COPY nydus-test-utils nydus-test-utils

ARG FEATURES=cli,uffd,fanotify,fileio,dragonfly
ENV RUSTFLAGS="-C target-feature=+crt-static" \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CC_aarch64_unknown_linux_musl=musl-gcc
# Cache mounts keep the cargo registry and the target dir across builds, refer
# to https://docs.docker.com/build/cache/optimize/#use-cache-mounts. The target
# dir also holds the host's build scripts, so each platform gets its own.
ARG TARGETARCH
# The build context leaves .git out, so the commit nydus reports comes from
# these, which nydus-config/build.rs reads from the environment.
ARG GIT_COMMIT_SHORT_HASH
ARG GIT_COMMIT_DATE
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git/db \
    --mount=type=cache,target=/src/target,id=nydus-target-${TARGETARCH} \
    target="$(uname -m)-unknown-linux-musl" \
    && rustup target add "${target}" \
    && cargo build --locked -p nydus --release --target "${target}" --features "${FEATURES}" \
    && cp "target/${target}/release/nydus" /nydus

# The Go binary cross-compiles on the build platform.
FROM --platform=$BUILDPLATFORM golang:1.25.5-bookworm@sha256:d9132cce84391efab786495288756d60e1da215b1f94e87860aeefc3d4c45b6d AS snapshotter

WORKDIR /src

COPY Makefile ./
COPY nydus-snapshotter/ nydus-snapshotter/

ARG TARGETOS TARGETARCH
ARG VERSION=unknown
ARG GIT_COMMIT=unknown
ARG BUILD_TIME=unknown
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    make build-snapshotter VERSION=${VERSION} GIT_COMMIT=${GIT_COMMIT} BUILD_TIME=${BUILD_TIME}

# The binaries the image ships. --build-context binaries=<dir> replaces this
# stage.
FROM scratch AS binaries

COPY --from=nydus /nydus /nydus
COPY --from=snapshotter /src/nydus-snapshotter/bin/nydus-snapshotter /nydus-snapshotter

# Both binaries run on the host, so they must be static, as the release
# workflow checks for its tarball.
FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3 AS verify

RUN apt-get update && apt-get install -y --no-install-recommends file \
    && rm -rf /var/lib/apt/lists/*

COPY --from=binaries /nydus /nydus-snapshotter /usr/local/bin/

RUN set -e; for bin in /usr/local/bin/nydus /usr/local/bin/nydus-snapshotter; do \
        file "${bin}" | grep -Eq 'statically linked|static-pie linked'; \
        "${bin}" --version; \
    done

# Nothing else runs in the Pod.
FROM gcr.io/distroless/static-debian12:latest@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2

COPY --from=verify /usr/local/bin/nydus /usr/local/bin/nydus-snapshotter /usr/local/bin/
COPY nydus-snapshotter/deploy/systemd/ /etc/systemd/system/
COPY nydus-snapshotter/deploy/nydus-snapshotter/ /etc/nydus-snapshotter/

ENTRYPOINT ["/usr/local/bin/nydus-snapshotter"]
CMD ["install"]
