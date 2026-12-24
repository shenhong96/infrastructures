#!/bin/sh
# Turns each mTLS part on only while nginx accepts its certificate files: bad ones must never stop 9091.
# Runs at container start, and as `40-mtls.sh reload` from the host after the files change.
set -eu
src=/etc/nginx/gateway
mkdir -p /etc/nginx/upstream

listener() { # port 9443
  if [ "$1" = mtls ]; then cp $src/mtls.conf /etc/nginx/conf.d/mtls.conf; else rm -f /etc/nginx/conf.d/mtls.conf; fi
}
coverage() { cp "$src/coverage-$1.conf" /etc/nginx/upstream/coverage.conf; }

on=
[ ! -e /etc/nginx/pki/tls.crt ] || on=listener
if [ "${COVERAGE_MTLS:-off}" = on ]; then
  if [ -e /etc/nginx/pki-client/tls.crt ]; then on="$on coverage"; else echo "coverage stays plain: no certificate" >&2; fi
fi

listener plain
coverage plain
if [ "${1:-}" = reload ]; then
  for part in $on; do $part mtls; done
  nginx -t -q
  nginx -s reload
else
  for part in $on; do
    $part mtls
    nginx -t -q || { echo "$part stays off mTLS: nginx refuses its certificate files" >&2; $part plain; }
  done
fi
