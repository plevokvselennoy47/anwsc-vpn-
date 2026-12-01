FROM rust:1.82-bookworm AS builder
WORKDIR /build
COPY backend/Cargo.toml backend/Cargo.toml
COPY backend/Cargo.lock backend/Cargo.lock
COPY backend/src backend/src
COPY src-tauri/src/vpn_import.rs src-tauri/src/vpn_import.rs
COPY src-tauri/src/vpn_profile.rs src-tauri/src/vpn_profile.rs
COPY src-tauri/src/updater.rs src-tauri/src/updater.rs
COPY src-tauri/src/network.rs src-tauri/src/network.rs
RUN cargo build --release --manifest-path backend/Cargo.toml

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl wget \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin anwsc
COPY --from=builder /build/backend/target/release/anwsc-zpn-backend /usr/local/bin/anwsc-zpn-backend
USER 10001:10001
WORKDIR /home/anwsc
ENV ANWSC_BACKEND_BIND=0.0.0.0:8787 \
    ANWSC_CONTAINER_MODE=1 \
    RUST_LOG=warn
EXPOSE 8787
HEALTHCHECK --interval=5s --timeout=3s --retries=6 --start-period=5s \
    CMD wget -q -O- --header="X-ANWSC-TOKEN: ${ANWSC_BACKEND_TOKEN}" \
        http://127.0.0.1:8787/health >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/anwsc-zpn-backend"]
