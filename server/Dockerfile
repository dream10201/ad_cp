FROM rust:1-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends libclang-dev libkrb5-dev pkg-config
WORKDIR /src
COPY src/account.rs src/domain.rs src/
COPY server/Cargo.toml server/Cargo.lock server/
COPY server/src server/src
COPY server/web server/web
WORKDIR /src/server
RUN cargo test --release --locked && cargo build --release --locked

FROM debian:bookworm-slim
LABEL org.opencontainers.image.source="https://github.com/dream10201/ad_cp"
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates tzdata krb5-user \
    && rm -r /var/lib/apt/lists/* \
    && mkdir -p /data /keys \
    && chown 10001:10001 /data /keys \
    && chmod 700 /data /keys
COPY --from=build /src/server/target/release/ad_cp-server /ad_cp-server
ENV ADCP_DATA=/data ADCP_KEYS=/keys TZ=Asia/Shanghai KRB5_CONFIG=/etc/krb5.conf:/tmp/adcp-krb5.conf
VOLUME ["/data", "/keys"]
EXPOSE 8443
USER 10001:10001
ENTRYPOINT ["/ad_cp-server"]
