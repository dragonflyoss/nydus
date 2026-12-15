FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS nydus-builder

WORKDIR /app/nydus

RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake libprotobuf-dev musl-tools protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

COPY . .

RUN target="$(uname -m)-unknown-linux-musl" && \
    rustup target add "${target}" && \
    cargo build --release --locked --target "${target}" -p nydus --features cli,uffd,fanotify,fileio,dragonfly && \
    cp "target/${target}/release/nydus" /usr/local/bin/nydus

FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS snapshotter-builder

WORKDIR /app/nydus

COPY . .

ARG TARGETOS TARGETARCH
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} make build-snapshotter

FROM alpine:3.23.4@sha256:5b10f432ef3da1b8d4c7eb6c487f2f5a8f096bc91145e68878dd4a5019afde11 AS health

ENV GRPC_HEALTH_PROBE_VERSION=v0.4.53

RUN if [ "$(uname -m)" = "ppc64le" ]; then \
    wget -qO/bin/grpc_health_probe https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/${GRPC_HEALTH_PROBE_VERSION}/grpc_health_probe-linux-ppc64le; \
    elif [ "$(uname -m)" = "aarch64" ]; then \
    wget -qO/bin/grpc_health_probe https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/${GRPC_HEALTH_PROBE_VERSION}/grpc_health_probe-linux-arm64; \
    else \
    wget -qO/bin/grpc_health_probe https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/${GRPC_HEALTH_PROBE_VERSION}/grpc_health_probe-linux-amd64; \
    fi && \
    chmod +x /bin/grpc_health_probe

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

COPY --from=nydus-builder /usr/local/bin/nydus /usr/local/bin/nydus
COPY --from=snapshotter-builder /app/nydus/nydus-snapshotter/bin/nydus-snapshotter /usr/local/bin/nydus-snapshotter
COPY --from=health /bin/grpc_health_probe /bin/grpc_health_probe
COPY nydus-snapshotter/deploy/systemd/ /etc/systemd/system/
COPY nydus-snapshotter/deploy/nydus-snapshotter/ /etc/nydus-snapshotter/

ENTRYPOINT ["/usr/local/bin/nydus-snapshotter"]
CMD ["install"]
