# syntax=docker/dockerfile:1
#
# Lizen multi-stage, multi-architecture image (linux/amd64, linux/arm64).
#   docker build -f deploy/Dockerfile -t lizen:local .
#
# The final image is distroless (no shell, no curl), runs as non-root
# (UID/GID 65532) and ships a single binary with the dashboard embedded.

# ---------------------------------------------------------------------------
# Stage 1: build the React dashboard
# ---------------------------------------------------------------------------
FROM node:22-alpine AS web-builder

WORKDIR /src/web

# Install dependencies from the committed lockfile only, so source changes do
# not invalidate this layer.
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund

# Now copy the web sources and build web/dist.
COPY web/ ./
RUN npm run build

# ---------------------------------------------------------------------------
# Stage 2: build the release single binary with embedded UI
# ---------------------------------------------------------------------------
FROM rust:1.90-bookworm AS rust-builder

WORKDIR /src

# Copy the workspace manifests and crates first. Cargo.toml already configures
# [profile.release] with lto = true, strip = true, opt-level = "z".
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# web/dist is gitignored and .dockerignore'd; it comes from the web-builder.
COPY --from=web-builder /src/web/dist ./web/dist

RUN cargo build --release --locked -p lizen-server --features embed-ui \
    && mkdir -p /out/data

# ---------------------------------------------------------------------------
# Stage 3: minimal distroless runtime (non-root, zero shell, zero curl)
# ---------------------------------------------------------------------------
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

WORKDIR /data

# Single static-ish binary and a pre-created writable data directory owned by
# the distroless nonroot user (65532:65532).
COPY --from=rust-builder /src/target/release/lizen /usr/local/bin/lizen
COPY --from=rust-builder --chown=65532:65532 /out/data /data

ENV LIZEN_BIND=0.0.0.0:8080 \
    LIZEN_DATABASE_URL=sqlite:///data/lizen.db?mode=rwc \
    LIZEN_MODE=self_hosted \
    LIZEN_TRUST_PROXY=false \
    LIZEN_COOKIE_SECURE=true

VOLUME ["/data"]
EXPOSE 8080

USER nonroot:nonroot

# Built-in, dependency-free health probe: lizen doctor checks the database,
# migrations, master-key self-test, admin initialization and embedded UI.
HEALTHCHECK --interval=30s --timeout=8s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/lizen", "doctor"]

ENTRYPOINT ["/usr/local/bin/lizen"]
CMD ["serve"]
