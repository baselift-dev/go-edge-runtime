FROM rust:1.82.0-slim-bookworm@sha256:1111c28d995d06a7863ba6cea3b3dcb87bebe65af8ec5517caaf2c8c26f38010
RUN apt-get update && apt-get install -y --no-install-recommends clang lld cmake pkg-config libssl-dev make git python3 ca-certificates && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_TOOLCHAIN=1.82.0
WORKDIR /src
