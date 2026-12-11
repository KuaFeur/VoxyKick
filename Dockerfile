FROM rust:1-bookworm AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --release

FROM postgres:19-bookworm
ENV PORT=8080 \
    POSTGRES_USER=voxykick \
    POSTGRES_DB=voxykick \
    PGDATA=/home/container/data/postgres
WORKDIR /app
COPY --from=builder /app/target/release/voxykick /usr/local/bin/voxykick
COPY docker/entrypoint.sh /usr/local/bin/voxykick-entrypoint
RUN chmod +x /usr/local/bin/voxykick-entrypoint
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/voxykick-entrypoint"]
