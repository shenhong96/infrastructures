#!/bin/sh
# Turns port 9443 on only while nginx can use its certificate files: they must never stop 9091.
# Runs at container start, and as `40-mtls.sh reload` from the host after the files change.
# `40-mtls.sh check` fails while the port should be open and is not.
set -eu
exec 9>/run/40-mtls.lock
flock 9
on=/etc/nginx/conf.d/mtls.conf
# `nginx -t` does not notice a taken port, and nginx started on one exits. 24E3 = 9443, 0A = listening.
taken() { cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -qE ':24E3 [0-9A-F]+:0000 0A'; }

if [ "${1:-}" = check ]; then
  [ -e /etc/nginx/pki/tls.crt ] || exit 0
  [ -e "$on" ] || exit 1
  # `nginx -s reload` answers before it binds, and nginx may only just be starting.
  for _ in 1 2 3 4 5; do ! taken || exit 0; sleep 1; done
  echo "9443 is configured, but nothing listens on it" >&2
  exit 1
elif [ "${1:-}" != reload ]; then
  rm -f "$on"
  [ -e /etc/nginx/pki/tls.crt ] || exit 0
  if taken; then echo "9443 stays off: the port is taken" >&2; exit 0; fi
  cp /etc/nginx/gateway/mtls.conf "$on"
  nginx -t -q || { echo "9443 stays off: nginx refuses its certificate files" >&2; rm "$on"; }
elif [ ! -e /etc/nginx/pki/tls.crt ]; then
  rm -f "$on"
  nginx -s reload
elif [ -e "$on" ]; then
  nginx -t -q
  nginx -s reload
else
  if taken; then echo "9443 is taken" >&2; exit 1; fi
  cp /etc/nginx/gateway/mtls.conf "$on"
  nginx -t -q || { rm "$on"; exit 1; }
  nginx -s reload
fi
