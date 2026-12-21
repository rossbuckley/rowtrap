# syntax=docker/dockerfile:1
# STRIDE multi-stage build: compile a release binary, ship it on a slim, non-root runtime.

FROM rust:1-slim-trixie AS builder
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake clang pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p stride-cli \
 && install -m 0755 target/release/stride /usr/local/bin/stride

FROM debian:trixie-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin stride
COPY --from=builder /usr/local/bin/stride /usr/local/bin/stride
USER 10001:10001
EXPOSE 6432 9432
ENTRYPOINT ["/usr/local/bin/stride"]
CMD ["proxy", "--listen", "0.0.0.0:6432", "--upstream", "postgres:5432", "--metrics-listen", "0.0.0.0:9432"]
