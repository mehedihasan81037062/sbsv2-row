# SBS v2 hub — small rustls build for Koyeb free tier
FROM rust:1-slim AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --release

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /app/target/release/sbs-v2 /usr/local/bin/sbs-v2
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["sbs-v2"]
