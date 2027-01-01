# ---------- Debian stable build toolchain ----------
# Copy only cargo-chef 0.1.78 from the pinned tool image.
FROM lukemathwalker/cargo-chef@sha256:761e474e76551473eaee73408dae2b3c93752c9451a2b7ed654b15d3418f1b05 AS chef-tools
FROM rust:1.101.0-trixie AS chef
COPY --from=chef-tools /usr/local/cargo/bin/cargo-chef /usr/local/cargo/bin/
WORKDIR /app
RUN test "$(rustc --version | cut -d ' ' -f 2)" = "1.101.0"
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential binutils ca-certificates clang cmake lld musl-tools pkg-config python3 tzdata \
    && rm -rf /var/lib/apt/lists/*
# Build the native container architecture as a fully static musl executable.
# The release workflow currently publishes linux/amd64.
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
        amd64) target=x86_64-unknown-linux-musl ;; \
        arm64) target=aarch64-unknown-linux-musl ;; \
        *) echo "Unsupported Keylo container build architecture" >&2; exit 1 ;; \
    esac; \
    printf '%s' "$target" > /tmp/keylo-target; \
    rustup target add "$target"
ENV CC_x86_64_unknown_linux_musl=musl-gcc \
    CC_aarch64_unknown_linux_musl=musl-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"

# ---------- Dependency cache ----------
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json \
    && python3 scripts/normalize_cargo_chef_recipe.py recipe.json

FROM chef AS builder
ARG KEYLO_EXTERNAL_ACME=0
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --target "$(cat /tmp/keylo-target)" --recipe-path recipe.json
COPY . .
ENV SQLX_OFFLINE=true
RUN set -eu; \
    case "$KEYLO_EXTERNAL_ACME" in \
        0) cargo build --locked --release --bin keylo --target "$(cat /tmp/keylo-target)" ;; \
        1) cargo build --locked --release --bin keylo --features external-acme --target "$(cat /tmp/keylo-target)" ;; \
        *) echo "KEYLO_EXTERNAL_ACME must be 0 or 1" >&2; exit 1 ;; \
    esac

# Assemble the minimal rootfs in the Debian builder. Fail closed if the
# executable requires any dynamic loader or shared library.
RUN set -eu; \
    binary="/app/target/$(cat /tmp/keylo-target)/release/keylo"; \
    readelf -lW "$binary" > /tmp/keylo-program-headers; \
    readelf -dW "$binary" > /tmp/keylo-dynamic-section; \
    if grep -q 'INTERP' /tmp/keylo-program-headers \
        || grep -q '(NEEDED)' /tmp/keylo-dynamic-section; then \
        echo "Keylo is not fully statically linked" >&2; exit 1; \
    fi; \
    install -D -m 0755 "$binary" /runtime/app/keylo; \
    install -D -m 0644 LICENSE /runtime/usr/share/licenses/keylo/LICENSE; \
    strip --strip-unneeded /runtime/app/keylo; \
    install -D -m 0644 /etc/ssl/certs/ca-certificates.crt /runtime/etc/ssl/certs/ca-certificates.crt; \
    install -D -m 0644 /usr/share/zoneinfo/Etc/UTC /runtime/etc/localtime; \
    install -d -m 0755 /runtime/app/keys /runtime/app/logs; \
    install -d -m 1777 /runtime/tmp; \
    /runtime/app/keylo --version; \
    if [ "$KEYLO_EXTERNAL_ACME" = 1 ]; then /runtime/app/keylo external-acme --help; fi; \
    echo "Verified static Keylo ELF: no interpreter or shared libraries"

# ---------- Backend-only runtime image ----------
FROM scratch AS backend
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later"
WORKDIR /app
COPY --from=builder /runtime/ /
ENV APP_ENV=production \
    ENVIRONMENT=production \
    SERVER_ADDR=0.0.0.0 \
    TZ=UTC \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    RUST_LOG=keylo=info,axum=info
EXPOSE 2345
HEALTHCHECK --interval=10s --timeout=5s --retries=12 --start-period=20s CMD ["/app/keylo", "healthcheck"]
ENTRYPOINT ["/app/keylo"]

# Keep existing --target runtime callers on the backend-only package.
FROM backend AS runtime
