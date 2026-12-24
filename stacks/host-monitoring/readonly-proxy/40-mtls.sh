#!/bin/sh
# Turns port 9443 on only while nginx accepts its certificate files: bad ones must never stop 9091.
# Runs at container start, and as `40-mtls.sh reload` from the host after the files change.
set -eu
on=/etc/nginx/conf.d/mtls.conf
if [ -e /etc/nginx/pki/tls.crt ]; then
  cp /etc/nginx/gateway/mtls.conf "$on"
else
  rm -f "$on"
fi
if [ "${1:-}" = reload ]; then
  nginx -t -q
  nginx -s reload
elif [ -e "$on" ] && ! nginx -t -q; then
  echo "9443 stays off: nginx refuses its certificate files" >&2
  rm "$on"
fi
