# ---- build stage ----
FROM rust:1.90-slim AS builder
WORKDIR /app
# deps untuk bundled sqlite (gcc) sudah ada di image rust slim (cc). 
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

# ---- runtime stage ----
FROM debian:trixie-slim
WORKDIR /app
# runtime butuh sh untuk fitur "cetak struk" (sengaja, demo command injection)
COPY --from=builder /app/target/release/kasir_app /app/kasir_app
RUN mkdir -p /app/data /app/reports
EXPOSE 8080
CMD ["/app/kasir_app"]
