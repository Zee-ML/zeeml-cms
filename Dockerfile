# Multi-stage Pure-Rust Dockerfile for ZeeML CMS (~25 MB final image)
FROM rust:1.85-slim-bookworm AS builder
WORKDIR /build
COPY . .
RUN cargo build --release --bin zeeml-cms

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /build/target/release/zeeml-cms /usr/local/bin/zeeml-cms

ENV ZEEML_CMS_CONTAINER=1
ENV ZEEML_CMS_ENV=production
ENV ZEEML_CMS_HOST=0.0.0.0
ENV ZEEML_CMS_PORT=5090
ENV ZEEML_CMS_DATA_DIR=/data

VOLUME ["/data"]
EXPOSE 5090

ENTRYPOINT ["zeeml-cms"]
CMD ["start"]
