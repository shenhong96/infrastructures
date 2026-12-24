#!/bin/sh
# Opens port 9443 once nginx accepts its certificate files; until then nginx idles without a port.
# Runs at container start, and as `40-mtls.sh reload` from the host after the files change.
set -eu
on=/etc/nginx/conf.d/mtls.conf
rm -f /etc/nginx/conf.d/default.conf
if [ -e /etc/nginx/pki/tls.crt ]; then cp /etc/nginx/mtls.conf "$on"; else rm -f "$on"; fi
if [ "${1:-}" = reload ]; then
  nginx -t -q
  nginx -s reload
elif ! nginx -t -q; then
  echo "9443 stays off: nginx refuses its certificate files" >&2
  rm -f "$on"
fi
