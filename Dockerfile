FROM rust:1.100-slim AS builder

WORKDIR /app

# No dependency-caching layer: images are only built on `v*` tags, and GitHub
# Actions caches can't be read across tags, so it would never hit.
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release

# Runtime stage
# Runs as UID 65534 (nonroot). Mount a writable volume for the cache directory
# and ensure it is owned by this user, e.g.:
#   docker run -v /host/cache:/app/cache ...
#   chown 65534:65534 /host/cache
FROM gcr.io/distroless/cc-debian13:nonroot

COPY --from=builder /app/target/release/proxistry .
EXPOSE 5000

ENTRYPOINT ["./proxistry"]
CMD ["--config", "/etc/proxistry/config.toml"]
