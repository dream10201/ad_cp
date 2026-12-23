FROM rust:1-alpine AS build
RUN apk add --no-cache build-base
WORKDIR /src
COPY src/account.rs src/domain.rs src/
COPY server/Cargo.toml server/Cargo.lock server/
COPY server/src server/src
COPY server/web server/web
WORKDIR /src/server
RUN cargo test --release --locked && cargo build --release --locked

FROM alpine:3.23
LABEL org.opencontainers.image.source="https://github.com/dream10201/ad_cp"
RUN apk add --no-cache ca-certificates tzdata krb5 \
    && mkdir -p /data /keys \
    && chown 10001:10001 /data /keys \
    && chmod 700 /data /keys
COPY --from=build /src/server/target/release/ad_cp-server /ad_cp-server
ENV ADCP_DATA=/data ADCP_KEYS=/keys TZ=Asia/Shanghai
VOLUME ["/data", "/keys"]
EXPOSE 8443
USER 10001:10001
ENTRYPOINT ["/ad_cp-server"]
