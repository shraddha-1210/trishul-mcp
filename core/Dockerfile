# Trishul Layer 0 (Rust reference monitor). Compiled and unit-tested here, so the Windows host
# needs no Rust toolchain. -j 2 keeps the laptop from overheating during the build.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY src src
RUN cargo test --release -j 2 && cargo build --release -j 2

FROM debian:bookworm-slim
RUN useradd --system --no-create-home trishul
COPY --from=build /src/target/release/trishul-core /usr/local/bin/trishul-core
COPY --from=build /src/Cargo.lock /usr/share/trishul/Cargo.lock
COPY config.toml /etc/trishul/config.toml
USER trishul
EXPOSE 8766
ENTRYPOINT ["trishul-core", "/etc/trishul/config.toml"]
