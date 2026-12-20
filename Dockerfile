# Bidara — image multi-stage (server + poller + importer dalam satu image).
# Build: docker build -t bidara:0.1.0 .
FROM rust:1-slim-bookworm AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY assets ./assets
RUN cargo build --release -p bidara-server -p bidara-poller -p bidara-import

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata curl openssh-client sshpass iputils-ping traceroute \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /nonexistent --shell /usr/sbin/nologin bidara
ENV TZ=Asia/Jakarta
COPY --from=build /src/target/release/bidara-server /usr/local/bin/
COPY --from=build /src/target/release/bidara-poller /usr/local/bin/
COPY --from=build /src/target/release/bidara-import /usr/local/bin/
RUN mkdir -p /var/lib/bidara/backups && chown -R bidara:bidara /var/lib/bidara
USER bidara
EXPOSE 8180
# Default: dashboard. Poller/importer: override command di compose/systemd.
CMD ["bidara-server"]
