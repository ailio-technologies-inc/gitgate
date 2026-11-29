# A static gitgate on distroless: no shell, no package manager, a non-root user.
FROM rust:1.96-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-unknown-linux-musl
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && echo '' > src/lib.rs \
 && cargo build --release --locked --target x86_64-unknown-linux-musl && rm -rf src
COPY src ./src
RUN touch src/main.rs src/lib.rs && cargo build --release --locked --target x86_64-unknown-linux-musl

# `docker build --target cache .`: the same binary with git, for the fetch cache (GITGATE_CACHE_DIR). Mount a volume there.
FROM debian:bookworm-slim AS cache
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 65532 --home-dir /nonexistent --shell /usr/sbin/nologin nonroot \
 && mkdir -p /var/cache/gitgate && chown nonroot /var/cache/gitgate
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/gitgate /gitgate
ENV GITGATE_LISTEN=0.0.0.0:8080 GITGATE_CACHE_DIR=/var/cache/gitgate
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/gitgate"]

# The default image (the last stage): no git, no fetch cache.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/gitgate /gitgate
ENV GITGATE_LISTEN=0.0.0.0:8080
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/gitgate"]
