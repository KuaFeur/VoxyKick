# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS builder
ARG TARGETARCH
WORKDIR /build

COPY Cargo.toml Cargo.lock ./

# Compile dependencies in a cacheable layer; application and migration changes
# only rebuild the VoxyKick crate.
RUN mkdir -p src && printf 'fn main() {}\n' > src/main.rs
RUN if [ "$TARGETARCH" = "arm64" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
      && rm -rf /var/lib/apt/lists/* \
      && rustup target add aarch64-unknown-linux-gnu \
      && CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
         AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
         CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
         cargo build --locked --release --target aarch64-unknown-linux-gnu; \
    else \
      cargo build --locked --release; \
    fi

COPY src ./src
COPY migrations ./migrations
# COPY preserves source timestamps; force Cargo to rebuild after the dummy main.
RUN touch src/main.rs && if [ "$TARGETARCH" = "arm64" ]; then \
      CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
      AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
      cargo build --locked --release --target aarch64-unknown-linux-gnu \
      && cp target/aarch64-unknown-linux-gnu/release/voxykick /build/voxykick; \
    else \
      cargo build --locked --release \
      && cp target/release/voxykick /build/voxykick; \
    fi

FROM postgres:19-bookworm AS runtime
ENV PORT=8080 \
    POSTGRES_USER=voxykick \
    POSTGRES_DB=voxykick \
    PGDATA=/home/container/data/postgres \
    RUST_LOG=info,sqlx=warn
WORKDIR /home/container

COPY --from=builder /build/voxykick /usr/local/bin/voxykick
COPY docker/entrypoint.sh /usr/local/bin/voxykick-entrypoint
RUN chmod 0755 /usr/local/bin/voxykick /usr/local/bin/voxykick-entrypoint

EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/voxykick-entrypoint"]
