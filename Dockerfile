# syntax=docker/dockerfile:1

# Build stage: compile the release binary against the same glibc as the runtime.
FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin mcpgate

# Runtime stage: distroless (glibc + CA certificates only), non-root user.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/mcpgate /usr/local/bin/mcpgate
USER nonroot:nonroot
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/mcpgate"]
CMD ["serve", "-c", "/etc/mcpgate/mcpgate.toml"]
