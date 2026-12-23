# Caddy stays on 2.8.4 on purpose: the unmaintained caddy2-filter may not build against a newer one.
FROM caddy:2.11.4-builder-alpine AS builder

RUN xcaddy build v2.8.4 \
    --with github.com/caddy-dns/cloudflare@89f16b99c18e \
    --with github.com/sjtug/caddy2-filter@04be952a71e1

FROM caddy:2.11.4-alpine

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
