# Multi-stage Pure-Rust Dockerfile for ZeeML CMS (uses compiled-in webpki-roots; zero OS CA dependency)
FROM rust:1.85-slim-bookworm AS builder
WORKDIR /build
COPY . .
RUN cargo build --release --bin zeeml-cms

FROM debian:bookworm-slim
RUN useradd -u 10001 -m -s /usr/sbin/nologin zeeml \
    && mkdir -p /data \
    && chown -R zeeml:zeeml /data
WORKDIR /app
COPY --from=builder /build/target/release/zeeml-cms /usr/local/bin/zeeml-cms

ENV ZEEML_CMS_CONTAINER=1
ENV ZEEML_CMS_ENV=production
ENV ZEEML_CMS_HOST=0.0.0.0
ENV ZEEML_CMS_PORT=5090
ENV ZEEML_CMS_DATA_DIR=/data

USER 10001
VOLUME ["/data"]
EXPOSE 5090

ENTRYPOINT ["zeeml-cms"]
CMD ["start"]
