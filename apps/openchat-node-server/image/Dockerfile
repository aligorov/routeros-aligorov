FROM alpine:3.20

ARG TARGETARCH
LABEL org.opencontainers.image.version="1.2.1" \
      org.opencontainers.image.source="https://github.com/aligorov/openchat" \
      org.opencontainers.image.revision="9eed9f000d31a3e723699d7d9e4abbbf9dcf9cd6"

RUN apk add --no-cache ca-certificates curl tzdata libcap su-exec && \
    addgroup -S openchat && adduser -S openchat -G openchat && \
    mkdir -p /var/lib/openchat /app && \
    chown openchat:openchat /var/lib/openchat && chmod 700 /var/lib/openchat

COPY --chmod=0755 openchat-node-linux-${TARGETARCH} /app/openchat-node
COPY --chmod=0755 entrypoint.sh /entrypoint.sh
RUN setcap cap_net_bind_service=+ep /app/openchat-node

WORKDIR /app
EXPOSE 4433/udp 8443/tcp 8444/tcp
VOLUME ["/var/lib/openchat"]
ENTRYPOINT ["/entrypoint.sh"]
