FROM quay.io/pypa/manylinux2014:latest@sha256:5146d863e392b5de74ce7440113ab7dafcd68e06055c4d9f716211b5fcb07afd AS nydus-builder

ARG PROTOC_VERSION=21.12
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
RUN curl -sSfLo /tmp/protoc.zip https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/protoc-${PROTOC_VERSION}-linux-$(uname -m | sed s/aarch64/aarch_64/).zip && \
    unzip -q /tmp/protoc.zip -d /usr/local
ENV PATH=/root/.cargo/bin:$PATH

WORKDIR /app/nydus

COPY . .

RUN cargo build --release --locked -p nydus --features cli,uffd,fanotify,fileio,dragonfly && \
    cp target/release/nydus /usr/local/bin/nydus

FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS snapshotter-builder

WORKDIR /app/nydus

COPY . .

ARG TARGETOS TARGETARCH
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} make build-snapshotter

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS health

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
